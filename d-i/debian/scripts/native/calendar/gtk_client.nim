## Native GTK4 client candidate. All GTK and presentation operations are
## on the main context; C GTask owns bounded socket I/O. No journal,
## libcurl, libical, wallet, provider or local filesystem mutation is linked.
import std/[options,os,strutils]
import posix
import ../session/account
import ./[identity,activation,presentation,ui_contract,ui_async,window_route,extension_preferences,extension_async,borrowed_text]

proc cbool(value: bool): cint {.inline.} =
  if value: 1.cint else: 0.cint

{.compile:"gtk_view.c".}
type
  GtkRow {.importc:"struct lc_gtk_row",header:"\"gtk_view.h\"",bycopy.} = object
    token,title,subtitle,state:BorrowedText
  GtkForm {.importc:"struct lc_gtk_form_fields",header:"\"gtk_view.h\"",bycopy.} = object
    civil,zone,offset:BorrowedText
    lead,recurrence,urgency:cuint
    sound,allow_dnd,paused:cint
  GtkRemoteForm {.importc:"struct lc_gtk_remote_fields",header:"\"gtk_view.h\"",bycopy.} = object
    location,start,finish,due,zone:BorrowedText
    collection,recurrence,duration:cuint
  GtkLinkForm {.importc:"struct lc_gtk_link_fields",header:"\"gtk_view.h\"",bycopy.} = object
    zone:BorrowedText
    desktop_lead,desktop_repeat,phone_lead,phone_repeat,urgency:cuint
    desktop_enabled,phone_enabled,sound,allow_dnd:cint
  EventCb = proc(event:cint; value:BorrowedText; data:pointer) {.cdecl, raises: [].}
  CloseCb = proc(data:pointer):cint {.cdecl, raises: [].}
  LaunchCb = proc(app:pointer; argc:cint; argv:cstringArray):cint {.cdecl, raises: [].}
  RemovedCb = proc(window:pointer) {.cdecl, raises: [].}
  PendingCreateDraft = object
    ## Pure presentation draft carried across source switches while creating.
    ## Never holds row tokens, collection tokens or revisions.
    title,description,location,start,finish,due,zone:string
    recurrence,duration:cuint
    desktopLead,desktopRepeat,phoneLead,phoneRepeat,urgency:cuint
    desktopEnabled,phoneEnabled,sound,allowDnd,dirty:bool
{.push importc,cdecl,header:"\"gtk_view.h\"".}
proc lc_gtk_run(id:cstring; argc:cint; argv:cstringArray; launch:LaunchCb; removed:RemovedCb):cint
proc lc_gtk_window(app:pointer; manager:cint; event:EventCb; closing:CloseCb; data:pointer):pointer
proc lc_gtk_startup(window:pointer; message:cstring)
proc lc_gtk_ready(window:pointer)
proc lc_gtk_destroy(window:pointer)
proc lc_gtk_present(window:pointer)
proc lc_gtk_rows(window:pointer; rows:ptr GtkRow; count:csize_t; selected:cstring)
proc lc_gtk_scope(window:pointer; index:cuint)
proc lc_gtk_source(window:pointer; index:cuint)
proc lc_gtk_source_sensitive(window:pointer; enabled:cint)
proc lc_gtk_filter_options(window:pointer; labels:ptr BorrowedText)
proc lc_gtk_local_filter(window:pointer; index:cuint; visible:cint)
proc lc_gtk_fields(window:pointer; title,description:cstring)
proc lc_gtk_focus_title(window:pointer)
proc lc_gtk_detail_view(window:pointer; hasItem:cint; title,schedule,location,
                        repeatText,reminders,description,emptyHeading,emptyBody:cstring;
                        canCreate,showRetry:cint)
proc lc_gtk_title(window:pointer):BorrowedText
proc lc_gtk_description(window:pointer):cstring
proc lc_gtk_free(value:cstring)
proc lc_gtk_status(window:pointer; message:cstring; busy:cint)
proc lc_gtk_controls(window:pointer; navigate,refresh,details,edit,fields,save,discardChanges,recover:cint)
proc lc_gtk_lifecycle(window:pointer; pause,resume,complete,cancel,confirm:cint)
proc lc_gtk_global_pause(window:pointer; visible,known,paused,enabled:cint)
proc lc_gtk_phone_scope(window:pointer; phone:cint)
proc lc_gtk_link_options(window:pointer; desktop,phone,repeat,urgency:ptr BorrowedText)
proc lc_gtk_link_load(window:pointer; fields:ptr GtkLinkForm)
proc lc_gtk_link_read(window:pointer; fields:ptr GtkLinkForm):cint
proc lc_gtk_local_zone(output:ptr char; capacity:csize_t):cint
proc lc_gtk_valid_zone(zone:cstring):cint
proc lc_gtk_civil_to_utc(zone:cstring; year,month,day,hour,minute,second:cint; output:ptr char):cint
proc lc_gtk_utc_to_civil(zone,utcCompact:cstring; output:ptr char):cint
proc lc_gtk_link_mode(window:pointer; editing,editable,available:cint)
proc lc_gtk_bulk(window:pointer; visible,enabled:cint)
proc lc_gtk_form_options(window:pointer; leads,recurrences,urgencies:ptr BorrowedText)
proc lc_gtk_form_reset(window:pointer; zone:cstring)
proc lc_gtk_form_mode(window:pointer; mode,editable,createAllowed:cint)
proc lc_gtk_form_load(window:pointer; fields:ptr GtkForm)
proc lc_gtk_form_read(window:pointer; fields:ptr GtkForm):cint
proc lc_gtk_remote_reset(window:pointer; labels:ptr BorrowedText; zone:cstring)
proc lc_gtk_remote_load(window:pointer; fields:ptr GtkRemoteForm)
proc lc_gtk_remote_form_mode(window:pointer; mode,event,editable,createAllowed:cint)
proc lc_gtk_remote_form_read(window:pointer; fields:ptr GtkRemoteForm):cint
proc lc_gtk_hold(app:pointer)
proc lc_gtk_release(app:pointer)
proc lc_gtk_id(output:ptr char):cint
{.pop.}

type Controller = object
  app,window:pointer
  runtime,home:string
  preferences:ExtensionPreferences
  extensionPending,extensionBlocked:bool
  manager,readOnly,inputInvalid,inputDirty,creating:bool
  scope:ViewScope
  source:CalendarSource
  filter:LocalFilter
  model:Presentation
  detail:Option[DetailProjection]
  localEdit,linkEdit,remoteEdit:Option[DetailProjection]
  localEditStale,linkEditStale,remoteEditStale:bool
  pending:Option[ViewRequest]
  notice:string
  confirmation:Option[ViewRequest]
  control:Option[ReminderControl]
  bulk:Option[LocalBulkReview]
  collections:seq[CollectionChoice]
  createRemoteOnRefresh,remoteCreateStale:bool
  pendingDraft:Option[PendingCreateDraft]

var state:Controller

proc freshId():OperationId =
  var bytes:array[33,char]
  if lc_gtk_id(addr bytes[0])==0:raise newException(IOError,"calendar request identity unavailable")
  operationId($cast[cstring](addr bytes[0]))

proc systemZone():string =
  var zone:array[129,char]
  if lc_gtk_local_zone(addr zone[0],csize_t(zone.len))!=0:
    let name = $cast[cstring](addr zone[0])
    if validZoneName(name):return name
  "Europe/Stockholm"

proc parseDigitsAt(raw:string; first,count:int):int =
  if first<0 or first+count>raw.len:raise newException(ValueError,"invalid date or time")
  for i in first..<first+count:
    if raw[i] notin {'0'..'9'}:raise newException(ValueError,"invalid date or time")
    result=result*10+ord(raw[i])-ord('0')

proc parseScheduleInput*(raw,zone:string):string =
  ## Accept canonical DATE/UTC strings or local wall-clock time in the chosen
  ## IANA timezone, converting strictly to canonical UTC via GLib GTimeZone.
  let text=raw.strip()
  if text.len==0:return ""
  if text.len in [8,10] or (text.len in [16,20] and text[^1]=='Z'):
    return parseRemoteDateInput(text)
  let hasSec=text.len==19
  if (text.len!=16 and not hasSec) or text[4]!='-' or text[7]!='-' or
      text[10] notin {' ','T'} or text[13]!=':' or (hasSec and text[16]!=':'):
    raise newException(ValueError,"Enter YYYY-MM-DD, YYYY-MM-DD HH:MM, or UTC (…Z).")
  let y=parseDigitsAt(text,0,4)
  let m=parseDigitsAt(text,5,2)
  let d=parseDigitsAt(text,8,2)
  let hh=parseDigitsAt(text,11,2)
  let mm=parseDigitsAt(text,14,2)
  let ss=if hasSec:parseDigitsAt(text,17,2) else:0
  let tz=zone.strip()
  if not validZoneName(tz) or lc_gtk_valid_zone(tz.cstring)==0:
    raise newException(ValueError,"Enter a valid IANA time zone (for example Europe/Stockholm or UTC).")
  var outUtc:array[17,char]
  let rc=lc_gtk_civil_to_utc(tz.cstring,cint(y),cint(m),cint(d),cint(hh),cint(mm),cint(ss),addr outUtc[0])
  if rc==1:
    raise newException(ValueError,"That time does not exist in " & tz & " (daylight-saving gap).")
  if rc==2:
    raise newException(ValueError,"That time occurs twice in " & tz & " (daylight-saving overlap); enter explicit UTC (…Z).")
  if rc!=0:
    raise newException(ValueError,"Invalid date, time, or time zone.")
  result = $cast[cstring](addr outUtc[0])
  validateDate(result,true)

proc formatUtcForDisplay(compact,zone:string):string =
  if compact.len==0:return ""
  if compact.len==8:
    return compact[0..<4] & "-" & compact[4..<6] & "-" & compact[6..<8]
  if compact.len==16 and compact[8]=='T' and compact[15]=='Z':
    var buf:array[20,char]
    if lc_gtk_utc_to_civil(zone.cstring,compact.cstring,addr buf[0])!=0:
      return $cast[cstring](addr buf[0])
  compact

proc formatRowSubtitle(raw,zone:string):string =
  ## Presentation-only conversion of canonical UTC timestamps in list subtitles
  ## into the local timezone so the list stays human-readable without changing
  ## coordinator projections.
  var i=0
  result=newStringOfCap(raw.len)
  while i<raw.len:
    if i+20<=raw.len and raw[i+4]=='-' and raw[i+7]=='-' and raw[i+10]=='T' and
        raw[i+13]==':' and raw[i+16]==':' and raw[i+19]=='Z':
      let compact=raw[i..<i+4] & raw[i+5..<i+7] & raw[i+8..<i+10] & "T" &
        raw[i+11..<i+13] & raw[i+14..<i+16] & raw[i+17..<i+19] & "Z"
      var buf:array[20,char]
      if lc_gtk_utc_to_civil(zone.cstring,compact.cstring,addr buf[0])!=0:
        result.add($cast[cstring](addr buf[0]))
        i+=20
        continue
    if i+16<=raw.len and raw[i+8]=='T' and raw[i+15]=='Z' and
        (i==0 or raw[i-1] notin {'0'..'9','A'..'Z','a'..'z'}):
      var buf:array[20,char]
      if lc_gtk_utc_to_civil(zone.cstring,raw[i..<i+16].cstring,addr buf[0])!=0:
        result.add($cast[cstring](addr buf[0]))
        i+=16
        continue
    if i+21<=raw.len and raw[i+4]=='-' and raw[i+7]=='-' and raw[i+10]==' ' and
        raw[i+11]==' ' and raw[i+14]==':' and raw[i+17..<i+21]==" UTC":
      let compact=raw[i..<i+4] & raw[i+5..<i+7] & raw[i+8..<i+10] & "T" &
        raw[i+12..<i+14] & raw[i+15..<i+17] & "00Z"
      var buf:array[20,char]
      if lc_gtk_utc_to_civil(zone.cstring,compact.cstring,addr buf[0])!=0:
        result.add($cast[cstring](addr buf[0]))
        i+=21
        continue
    result.add(raw[i])
    inc i

proc repeatDisplay(value:RemoteRecurrence):string =
  case value
  of remoteOnce:""
  of remoteDaily:"Daily"
  of remoteWeekly:"Weekly"
  of remoteMonthly:"Monthly"
  of remoteYearly:"Yearly"

proc formatScheduleSummary(form:RemoteForm; kind:CalendarKind; zone:string):string =
  if kind==eventKind:
    if form.start.len==8:
      let s=formatUtcForDisplay(form.start,zone)
      let e=formatUtcForDisplay(form.finish,zone)
      if e.len>0 and e!=s:return s & " – " & e & " (All day, end exclusive)"
      return s & " (All day)"
    let s=formatUtcForDisplay(form.start,zone)
    let e=formatUtcForDisplay(form.finish,zone)
    if e.len>=16 and s.len>=16 and s[0..<10]==e[0..<10]:
      return s & " – " & e[11..^1] & " (" & zone & ")"
    return s & " – " & e & " (" & zone & ")"
  let mins=taskDurationMinutes(form.start,form.due)
  if mins>0:
    return formatUtcForDisplay(form.start,zone) & " · " & $mins & " min (" & zone & ")"
  if form.start.len>0 and form.due.len>0:
    let suffix=if form.start.len==16 or form.due.len==16:" (" & zone & ")" else:""
    return "Starts " & formatUtcForDisplay(form.start,zone) & " · Due " &
      formatUtcForDisplay(form.due,zone) & suffix
  if form.due.len>0:
    let suffix=if form.due.len==16:" (" & zone & ")" else:" (All day)"
    return "Due " & formatUtcForDisplay(form.due,zone) & suffix
  if form.start.len>0:
    let suffix=if form.start.len==16:" (" & zone & ")" else:" (All day)"
    return "Starts " & formatUtcForDisplay(form.start,zone) & suffix
  "No date set"

proc formatRemindersSummary(prefs:Option[LinkPreferences]):string =
  if prefs.isNone:return ""
  let p=prefs.get()
  if not p.desktopEnabled and not p.phoneEnabled:return "Off"
  var parts:seq[string]
  if p.desktopEnabled:
    parts.add("Local (" & (if p.desktopLead==0:"at time" else: $p.desktopLead & "m before") & ")")
  if p.phoneEnabled:
    parts.add("Phone (" & $p.phoneLead & "m before)")
  parts.join(" · ") & " · " & p.timezone

proc stateText(value:RowState):cstring =
  case value
  of currentRow:"Scheduled"
  of completedRow:"Completed"
  of pausedRow:"Paused"
  of deliveredRow:"Delivered"
  of expiredRow:"Expired"
  of cancelledRow:"Cancelled"
  of recoveryRow:"Recovery required"
  of archivedRow:"Archived"

proc status(value:string) =
  if state.window!=nil:
    let message = if state.notice.len>0:state.notice & "\n" & value else:value
    lc_gtk_status(state.window,message.cstring,cbool(state.pending.isSome or state.extensionPending))

proc dirty():bool =
  state.inputDirty or (state.model.draft().isSome and state.model.draft().get().dirty)

proc localFormOpen():bool = state.creating or state.localEdit.isSome or state.linkEdit.isSome or state.remoteEdit.isSome
proc editing():bool = localFormOpen() or state.model.draft().isSome
proc fenced():bool = state.model.pendingWrite().isSome or state.model.needsRecovery()
proc active():bool = state.pending.isSome or state.extensionPending

proc selectedRow():Option[ViewRow] =
  let selection = state.model.selection()
  if selection.isNone:return none(ViewRow)
  state.model.rowFor(selection.get())

proc freshProjection():bool = state.model.lastReadStatus()==success

proc matchesDetail(row:Option[ViewRow]):bool =
  if row.isNone or state.detail.isNone:return false
  let actual = state.detail.get().row
  string(actual.token)==string(row.get().token) and
    int64(actual.revision)==int64(row.get().revision) and actual.title==row.get().title

proc hasDetail():bool =
  if not freshProjection():return false
  return matchesDetail(selectedRow())

proc fruuxFailureMessage(st:ReplyStatus):string =
  case st
  of activation.readOnly:
    "Online · Fruux returned no readable calendars. Check permissions or switch to Local."
  of conflict:
    "No matching Fruux calendar was found for this view. Refresh to retry or switch to Local."
  else:
    "Online · Fruux is unavailable. Check network access, unlock KWallet or run Fruux credential setup in the System Menu, then click Refresh — or switch to Local."

proc updateDetailView() =
  if state.window==nil or state.manager or editing():return
  let zone=systemZone()
  if hasDetail():
    let detail=state.detail.get()
    var schedule=""
    var location=""
    var repeatText=""
    if detail.scheduleForm.isSome:
      let f=detail.scheduleForm.get()
      let itemZone=if detail.linkedForm.isSome and validZoneName(detail.linkedForm.get().timezone):
        detail.linkedForm.get().timezone else:zone
      schedule=formatScheduleSummary(f,if detail.row.kind==eventRow:eventKind else:taskKind,itemZone)
      location=f.location
      repeatText=repeatDisplay(f.recurrence)
    else:
      schedule=formatRowSubtitle(detail.row.subtitle,zone)
    let reminders=formatRemindersSummary(detail.linkedForm)
    lc_gtk_detail_view(state.window,1,detail.row.title.cstring,schedule.cstring,
      location.cstring,repeatText.cstring,reminders.cstring,detail.description.cstring,
      "","",0,0)
  elif selectedRow().isSome:
    let row=selectedRow().get()
    let sub=formatRowSubtitle(row.subtitle,zone)
    lc_gtk_detail_view(state.window,1,row.title.cstring,sub.cstring,"","","","",
      "","",0,0)
  else:
    let fresh=freshProjection()
    let canCreate=not state.readOnly and fresh and state.collections.len>0
    let showRetry=not fresh or (state.source==fruuxCalendar and state.collections.len==0)
    var emptyHeading,emptyBody:string
    if state.source==fruuxCalendar and not fresh:
      emptyHeading="Online · Fruux unavailable"
      emptyBody=fruuxFailureMessage(state.model.lastReadStatus())
    elif state.source==fruuxCalendar and state.collections.len==0:
      emptyHeading="No writable Fruux calendar"
      emptyBody="Connected to Online · Fruux, but no writable calendar was advertised for this view. Click Retry refresh or switch to Local."
    elif not fresh:
      emptyHeading="Calendar unavailable"
      emptyBody="Click Retry refresh to reconnect to the local calendar service."
    else:
      let srcName=if state.source==fruuxCalendar:"Online · Fruux" else:"Local"
      emptyHeading=(if state.scope==eventsView:"Events" else:"Tasks") & " · " & srcName
      emptyBody=if state.model.rows().len==0:
        (if state.scope==eventsView:"No events yet. Click New event to add one." else:"No tasks yet. Click New task to add one.")
      else:"Select an item from the list to view or edit it, or create a new one."
    lc_gtk_detail_view(state.window,0,"","","","","","",
      emptyHeading.cstring,emptyBody.cstring,cbool(canCreate),cbool(showRetry))

proc controls() =
  if state.window==nil:return
  # The controller is single-main-context owned. Snapshot the current
  # predicates once; each selection lookup otherwise walks the projection.
  let reviewing=state.confirmation.isSome
  let running=active()
  let blocked=fenced()
  let localOpen=localFormOpen()
  let draft=state.model.draft()
  let editOpen=localOpen or draft.isSome
  let isDirty=state.inputDirty or (draft.isSome and draft.get().dirty)
  let fresh=freshProjection()
  let idle=not running and not reviewing
  let available=idle and not blocked
  let navigate=available and not editOpen
  let row=selectedRow()
  let detailCurrent=fresh and matchesDetail(row)
  let canEdit=navigate and not state.readOnly and state.scope!=linkedRemindersView and detailCurrent and
    row.isSome and row.get().editable and state.detail.get().row.editable
  let canChange=available and ((state.creating and not state.remoteCreateStale) or
    (state.localEdit.isSome and not state.localEditStale) or
    (state.remoteEdit.isSome and not state.remoteEditStale) or
    (state.linkEdit.isSome and not state.linkEditStale) or (draft.isSome and not draft.get().stale))
  # A failed refresh retains rows and input for review, not write authority.
  # Standalone reminder creation does not depend on a list projection.
  let canSave=canChange and (fresh or (state.manager and state.creating))
  lc_gtk_controls(state.window,
    cbool(navigate),cbool(available and not localOpen),
    cbool(navigate and fresh and row.isSome),cbool(canEdit),
    cbool(canChange),cbool(canSave and (state.creating or state.linkEdit.isSome or (isDirty and (localOpen or not state.inputInvalid)))),
    cbool(available and editOpen),cbool(idle and state.model.needsRecovery()))
  lc_gtk_source_sensitive(state.window,cbool(sourceSwitchAllowed(state.manager,running,blocked,
    reviewing,editOpen,state.creating,isDirty)))
  let lifecycle=navigate and fresh and state.scope==localRemindersView and row.isSome and row.get().editable
  let scheduled=lifecycle and row.get().state==currentRow
  let paused=lifecycle and row.get().state==pausedRow
  let remoteAction=navigate and not state.manager and not state.readOnly and detailCurrent and
    row.isSome and row.get().editable and
    (state.source!=fruuxCalendar or state.detail.get().scheduleForm.isNone or
      state.detail.get().scheduleForm.get().recurrence==remoteOnce)
  let completeRemote=remoteAction and row.get().kind==taskRow and row.get().state==currentRow and
    (state.detail.get().scheduleForm.isNone or state.detail.get().scheduleForm.get().recurrence==remoteOnce)
  lc_gtk_lifecycle(state.window,cbool(scheduled),cbool(paused),
    cbool(scheduled or paused or completeRemote),cbool(scheduled or paused or remoteAction),cbool(reviewing))
  lc_gtk_phone_scope(state.window,cbool(state.scope==linkedRemindersView))
  lc_gtk_global_pause(state.window,cbool(state.scope in {localRemindersView,linkedRemindersView}),
    cbool(state.control.isSome),cbool(state.control.isSome and state.control.get().globalPaused),
    cbool(navigate))
  lc_gtk_bulk(state.window,cbool(state.scope==localRemindersView and state.filter.bulkAction().isSome),
    cbool(navigate and state.bulk.isSome and state.bulk.get().count>0))
  let formMode=if state.creating:1 elif state.localEdit.isSome:2 else:0
  lc_gtk_form_mode(state.window,cint(formMode),cbool(canChange),
    cbool(state.scope==localRemindersView and navigate))
  let remoteMode=if state.remoteEdit.isSome:2 elif state.creating and not state.manager:1 else:0
  lc_gtk_remote_form_mode(state.window,cint(remoteMode),
    cbool(state.scope==eventsView),cbool(canChange),
    cbool(not state.manager and not state.readOnly and navigate and fresh and state.collections.len>0))
  let linkMode=if state.linkEdit.isSome:1 elif state.creating and not state.manager:2 else:0
  lc_gtk_link_mode(state.window,cint(linkMode),cbool(canChange),
    cbool(navigate and not state.readOnly and detailCurrent and state.detail.get().linkedForm.isSome))
  if not state.manager and not editOpen:
    updateDetailView()

proc showNativeRows(rows:openArray[ViewRow]) =
  # The synchronous GTK bridge copies row text before emitting any selection
  # callback. State labels are static C strings; formatted subtitles stay alive
  # in a local seq for the duration of lc_gtk_rows.
  var subtitles=newSeq[string](rows.len)
  let zone=if not state.manager:systemZone() else:""
  var native=newSeq[GtkRow](rows.len)
  for i,row in rows:
    let sub=if not state.manager:formatRowSubtitle(row.subtitle,zone) else:row.subtitle
    subtitles[i]=sub
    native[i]=GtkRow(token:borrowText(string(row.token).cstring),title:borrowText(row.title.cstring),
      subtitle:borrowText(subtitles[i].cstring),state:borrowText(stateText(row.state)))
  let selection=state.model.selection()
  let selected=if selection.isSome:string(selection.get()) else:""
  lc_gtk_rows(state.window,(if native.len>0:addr native[0] else:nil),csize_t(native.len),selected.cstring)

proc showRows() =
  if state.window==nil:return
  if state.preferences.order==serverOrder:
    showNativeRows(state.model.rows())
  else:
    let ordered=orderedRows(state.model.rows(),state.preferences)
    showNativeRows(ordered)

proc showFields() =
  if state.window==nil or localFormOpen():return
  if state.model.draft().isSome:
    let draft = state.model.draft().get()
    lc_gtk_fields(state.window,draft.title.cstring,draft.description.cstring)
  elif not state.manager:
    updateDetailView()
  elif hasDetail():
    let detail = state.detail.get()
    lc_gtk_fields(state.window,detail.row.title.cstring,detail.description.cstring)
  else:
    let row = selectedRow()
    let title = if row.isSome:row.get().title else:""
    lc_gtk_fields(state.window,title.cstring,"")

proc scopeIndex():cuint =
  case state.scope
  of eventsView,localRemindersView:0
  of pendingTasksView,linkedRemindersView:1
  of allTasksView:2

proc readFailure(request:ViewRequest; message:string) =
  if request.verb==listView:
    state.collections.setLen(0)
    state.detail=none(DetailProjection)
    state.control=none(ReminderControl)
    state.bulk=none(LocalBulkReview)
    discard state.model.applyList(ListReply(requestId:request.id,status:unavailable))
    if not editing():showFields()
  elif request.verb==detailView:
    state.detail = none(DetailProjection)
    if not editing():showFields()
  status(message)

proc writeFailure(request:ViewRequest; provenNotSent:bool) =
  if request.verb in {editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView}:
    if provenNotSent:
      discard state.model.applyMutation(MutationReply(requestId:request.id,
        status:unavailable,effect:rejectedEffect))
      status("Coordinator unavailable. Your draft was not submitted.")
    else:
      discard state.model.writeTransportLost(request.id)
      status("Save outcome unknown. Check the original operation before retrying.")
  else:
    status("Recovery outcome unavailable. The original operation remains fenced.")

proc transportDone(transport:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].}
proc submit(request:ViewRequest):bool =
  if state.pending.isSome:return false
  var bound=request
  # The source is frozen with the exact request until its reply or recovery.
  bound.source=if state.manager:fruuxCalendar else:state.source
  let raw = encodeRequest(bound)
  state.pending = some(bound)
  lc_gtk_hold(state.app)
  if not startUiRequest(state.runtime,raw,transportDone):
    state.pending = none(ViewRequest)
    lc_gtk_release(state.app)
    return false
  status("Working…")
  controls()
  true

proc startCreation() {.raises: [CatchableError].}

proc requestDetail() =
  if active() or fenced() or editing() or not freshProjection():return
  let row=selectedRow()
  if row.isNone:return
  let request=ViewRequest(id:freshId(),scope:state.scope,verb:detailView,
    detailToken:row.get().token,detailRevision:row.get().revision)
  if not submit(request):readFailure(request,"Unable to load item details.")

proc refresh() =
  if active() or fenced() or localFormOpen():return
  let request = ViewRequest(id:freshId(),scope:state.scope,verb:listView,
    listFilter:(if state.scope==localRemindersView:state.filter else:allLocal))
  state.control=none(ReminderControl)
  state.bulk=none(LocalBulkReview)
  state.collections.setLen(0)
  state.model.beginRead(request.id)
  if not submit(request):readFailure(request,"Unable to start calendar refresh.")
  controls()

proc transportDone(transport:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].} =
  if state.pending.isNone:return
  let app=state.app
  defer:lc_gtk_release(app)
  let request = state.pending.get()
  state.pending = none(ViewRequest)
  var reload = false
  try:
    if transport!=0:
      if request.verb in {editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView,recoverView}:writeFailure(request,transport == -1)
      else:readFailure(request,"Calendar service unavailable. Refresh to retry.")
    else:
      if output.absent or length==0 or length>csize_t(UiResponseLimit):
        raise newException(ValueError,"invalid calendar response")
      let raw = output.copyBytes(int(length))
      case request.verb
      of listView:
        let reply = decodeListReply(raw)
        if string(reply.requestId)!=string(request.id):raise newException(ValueError,"list correlation")
        for row in reply.rows:
          if not belongs(row,request.scope) or int64(row.revision)<=0:
            raise newException(ValueError,"list scope")
        if (reply.omitted>0 or reply.collections.len>0) and request.scope notin {eventsView,pendingTasksView,allTasksView}:
          raise newException(ValueError,"invalid remote omission projection")
        if reply.control.isSome!=(request.scope in {localRemindersView,linkedRemindersView} and reply.status==success):
          raise newException(ValueError,"invalid global control projection")
        let bulkMode=if request.scope==localRemindersView:request.listFilter.bulkAction() else:none(LocalBulkAction)
        if reply.bulk.isSome!=(reply.status==success and bulkMode.isSome) or
            (reply.bulk.isSome and reply.bulk.get().action!=bulkMode.get()):
          raise newException(ValueError,"invalid bulk review projection")
        if not state.model.applyList(reply):raise newException(ValueError,"stale list")
        state.control=reply.control
        state.bulk=reply.bulk
        state.collections=reply.collections
        if reply.status==success:
          if not hasDetail():state.detail = none(DetailProjection)
          showRows()
          if not editing():showFields()
          let itemWord = if state.model.rows().len==1:" item" else:" items"
          status(if state.model.draft().isSome and state.model.draft().get().stale:
            "The item changed. Discard or review the draft before saving."
            else: $state.model.rows().len & itemWord &
              (if state.scope==localRemindersView:" · " & LocalFilterLabels[state.filter]
               elif not state.manager:(if state.source==fruuxCalendar:" · Online · Fruux" else:" · Local") else:"") &
              (if reply.omitted>0:" · " & $reply.omitted & " unverified; not shown" else:""))
          if state.createRemoteOnRefresh:
            if state.collections.len>0:
              state.createRemoteOnRefresh=false
              startCreation()
            else:
              status(if state.source==fruuxCalendar:
                "Connected to Online · Fruux, but no writable calendar was found. Refresh to retry or switch to Local."
                else:"No writable calendar is available. Refresh to retry or choose another source.")
        else:
          state.detail=none(DetailProjection)
          if not editing():showFields()
          status(if not state.manager and state.source==fruuxCalendar:
            fruuxFailureMessage(reply.status)
            else:"Refresh unavailable; existing items are read-only until refreshed.")
      of detailView:
        let reply = decodeDetail(raw)
        if string(reply.id)!=string(request.id):raise newException(ValueError,"detail correlation")
        if reply.status==success:
          let detail = reply.detail.get()
          if not belongs(detail.row,request.scope) or
              string(detail.row.token)!=string(request.detailToken) or
              int64(detail.row.revision)!=int64(request.detailRevision):
            raise newException(ValueError,"stale detail")
          if detail.localForm.isSome!=(request.scope==localRemindersView):
            raise newException(ValueError,"invalid local form projection")
          if detail.scheduleForm.isSome and request.scope notin {eventsView,pendingTasksView,allTasksView}:
            raise newException(ValueError,"invalid remote schedule projection")
          if detail.linkedForm.isSome and request.scope==localRemindersView:
            raise newException(ValueError,"invalid linked form projection")
          state.detail = some(detail)
          if not hasDetail():
            state.detail = none(DetailProjection)
            raise newException(ValueError,"detail mismatch")
          showFields()
          status(if detail.row.editable:"Ready." else:"Read-only item.")
        else:readFailure(request,"Details unavailable. Refresh to retry.")
      of editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView,recoverView:
        let reply = decodeMutationReply(raw)
        let expected = if request.verb==recoverView:request.operation else:request.id
        # Recovery replies report the original durable operation ID, not
        # the distinct status-query request identity.
        if string(reply.requestId)!=string(expected) or not state.model.applyMutation(reply):
          raise newException(ValueError,"mutation correlation")
        case reply.effect
        of committedEffect:
          state.creating=false
          state.remoteCreateStale=false
          state.pendingDraft=none(PendingCreateDraft)
          state.localEdit=none(DetailProjection)
          state.localEditStale=false
          state.remoteEdit=none(DetailProjection)
          state.remoteEditStale=false
          state.linkEdit=none(DetailProjection)
          state.linkEditStale=false
          state.notice=""
          state.control=none(ReminderControl)
          state.bulk=none(LocalBulkReview)
          state.inputDirty=false
          state.inputInvalid=false
          state.detail=none(DetailProjection)
          showRows()
          showFields()
          status("Saved. Refreshing…")
          reload=true
        of rejectedEffect:
          if state.creating and not state.manager:
            # The coordinator retires collection admission tokens after a
            # mutation turn. Preserve input but require a new catalog.
            state.remoteCreateStale=true
          if reply.status==conflict:
            state.control=none(ReminderControl)
            state.bulk=none(LocalBulkReview)
            if state.localEdit.isSome:state.localEditStale=true
            if state.remoteEdit.isSome:state.remoteEditStale=true
            if state.linkEdit.isSome:state.linkEditStale=true
          if not editing() and reply.status==conflict:
            state.detail=none(DetailProjection)
            showRows()
            showFields()
          status(if state.remoteCreateStale:
                   "Could not create item. Draft preserved; cancel and refresh to retry."
                 elif reply.status==conflict and state.linkEdit.isSome:
                   "Calendar or reminder settings changed. Cancel and refresh before retrying."
                 elif reply.status==conflict and (state.localEdit.isSome or state.remoteEdit.isSome):
                   "Item changed on the calendar. Draft preserved; cancel and refresh before editing again."
                 elif reply.status==conflict:"Item changed. Refresh before retrying."
                 elif reply.status==activation.invalid and state.linkEdit.isSome:
                   "No valid future occurrence or unsupported reminder timing. Check the date, time zone and channels."
                 elif reply.status==activation.invalid and state.creating:
                   "Invalid date, time, or time zone. Review the form and try again."
                 elif reply.status==activation.invalid and state.localEdit.isSome:
                   "Invalid schedule. A reschedule needs a different date/time and a future alert."
                 else:"Changes were not saved. Draft preserved.")
        of unknownEffect:status("Outcome unknown. Use Check outcome; do not resubmit.")
  except CatchableError:
    try:
      if request.verb in {editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView,recoverView}:writeFailure(request,false)
      else:readFailure(request,"Invalid or stale response; refresh required.")
    except CatchableError:
      if state.window!=nil:
        lc_gtk_status(state.window,"Calendar interface update failed; review operation status.",cbool(active()))
  finally:
    # Always release the startup page and the application hold, even if a
    # view update fails. A committed/unknown write is never resubmitted.
    if request.verb==listView and state.window!=nil:lc_gtk_ready(state.window)
    try:
      controls()
      if state.creating and state.window!=nil:lc_gtk_focus_title(state.window)
      if reload:
        try:refresh()
        except CatchableError:status("Saved; refresh unavailable.")
    except CatchableError:
      if state.window!=nil:
        lc_gtk_status(state.window,"Calendar interface update failed; review operation status.",cbool(active()))

proc changeInput() =
  if not editing() or active() or fenced():return
  state.inputDirty=true
  if localFormOpen():
    # Validate on explicit Save, not for each keystroke or large body paste.
    state.inputInvalid=false
    status(if state.manager:"Unsaved reminder." else:"Unsaved changes.")
    return
  let description = lc_gtk_description(state.window)
  if description==nil:
    state.inputInvalid=true
    status("Notes exceed the supported size.")
    return
  defer:lc_gtk_free(description)
  let body = $description
  try:
    let title = lc_gtk_title(state.window).copyText(4096 * 4)
    state.model.changeDraft(title,body)
    let titleLimit=if state.scope==localRemindersView:512 else:1024
    let bodyLimit=if state.scope==localRemindersView:8192 else:16384
    state.inputInvalid=title.len notin 1..titleLimit or body.len>bodyLimit
    status(if state.inputInvalid:"Title or notes exceed the supported size." else:"Unsaved changes.")
  except CatchableError:
    state.inputInvalid=true
    status("Title or notes contain unsupported text.")

proc readCreation():LocalForm =
  var fields:GtkForm
  if lc_gtk_form_read(state.window,addr fields)==0 or
      fields.lead>=cuint(LocalLeadMinutes.len) or
      fields.recurrence>cuint(ord(high(LocalRecurrence))) or
      fields.urgency>=cuint(LocalUrgencies.len):
    raise newException(ValueError,"invalid reminder options")
  let description=lc_gtk_description(state.window)
  if description==nil:raise newException(ValueError,"description too large")
  defer:lc_gtk_free(description)
  result=LocalForm(title: lc_gtk_title(state.window).copyText(4096 * 4),body: $description,
    civil: fields.civil.copyText(19 * 4),timezone: fields.zone.copyText(128 * 4),offset:parseOffset(fields.offset.copyText(9 * 4)),
    leadMinutes:LocalLeadMinutes[int(fields.lead)],recurrence:LocalRecurrence(fields.recurrence),
    urgency:LocalUrgencies[int(fields.urgency)],sound:fields.sound!=0,
    allowDnd:fields.allow_dnd!=0,paused:fields.paused!=0)
  validateForm(result)

proc dispatchLocalEdit(request:ViewRequest) =
  if state.localEdit.isNone or state.localEditStale or active() or fenced():return
  let bound=state.localEdit.get().row
  if request.verb!=localEditFormView or string(request.formToken)!=string(bound.token) or
      int64(request.formRevision)!=int64(bound.revision):return
  discard encodeRequest(request)
  state.model.beginRowWrite(request.id,request.formToken,request.formRevision)
  if not submit(request):writeFailure(request,true)

proc readRemoteEditor(fields:GtkRemoteForm):RemoteForm =
  if fields.recurrence>cuint(ord(high(RemoteRecurrence))):
    raise newException(ValueError,"Unsupported repeat interval.")
  let body=lc_gtk_description(state.window)
  if body==nil:raise newException(ValueError,"Notes exceed the supported size.")
  defer:lc_gtk_free(body)
  let tz=fields.zone.copyText(128 * 4).strip()
  if not validZoneName(tz) or lc_gtk_valid_zone(tz.cstring)==0:
    raise newException(ValueError,"Enter a valid IANA time zone (for example Europe/Stockholm or UTC).")
  let kind=if state.scope==eventsView:eventKind else:taskKind
  result=RemoteForm(summary: lc_gtk_title(state.window).copyText(4096 * 4),description: $body,
    location: fields.location.copyText(4096 * 4),
    start:parseScheduleInput(fields.start.copyText(20 * 4),tz),
    recurrence:RemoteRecurrence(fields.recurrence))
  if kind==eventKind:
    result.finish=parseScheduleInput(fields.finish.copyText(20 * 4),tz)
  elif fields.duration>0:
    if fields.duration>cuint(MaxTaskDurationMinutes):
      raise newException(ValueError,"Task length must be between 1 and 10080 minutes.")
    if result.start.len!=16:
      raise newException(ValueError,"Enter a start date and time (YYYY-MM-DD HH:MM) for a timed task.")
    result.due=taskDueFromDuration(result.start,int(fields.duration))
  elif state.remoteEdit.isSome:
    result.due=parseScheduleInput(fields.due.copyText(20 * 4),tz)
  else:
    raise newException(ValueError,"Enter a start time and task length.")
  try:
    result.validate(kind)
  except ValueError:
    raise newException(ValueError,if kind==eventKind:
      "Enter a title, valid start, and an end after start (all-day events need both start and end dates)."
      else:"Enter a title and valid task schedule (due must follow start).")

proc dispatchRemoteEdit(request:ViewRequest) =
  if state.remoteEdit.isNone or state.remoteEditStale or active() or fenced() or
      request.verb!=editMetadataView or request.scheduleForm.isNone:return
  let bound=state.remoteEdit.get().row
  if string(request.editToken)!=string(bound.token) or int64(request.editRevision)!=int64(bound.revision):return
  discard encodeRequest(request)
  state.model.beginRowWrite(request.id,request.editToken,request.editRevision)
  if not submit(request):writeFailure(request,true)

proc readLinkedPreferences(expected:Revision; zoneOverride = ""):LinkPreferences =
  var fields:GtkLinkForm
  if lc_gtk_link_read(state.window,addr fields)==0 or fields.desktop_lead>=cuint(LeadMinutes.len) or
      fields.desktop_repeat>=cuint(DesktopIntervals.len) or
      fields.phone_lead>=cuint(PhoneLeadMinutes.len) or fields.phone_repeat>=cuint(PhoneIntervals.len) or
      fields.urgency>=cuint(LocalUrgencies.len):
    raise newException(ValueError,"unsupported reminder settings")
  let zoneText=if zoneOverride.len>0:zoneOverride else:fields.zone.copyText(128 * 4).strip()
  result=LinkPreferences(expected:expected,timezone:zoneText,
    desktopLead:LeadMinutes[int(fields.desktop_lead)],desktopRepeat:DesktopIntervals[int(fields.desktop_repeat)],
    phoneLead:PhoneLeadMinutes[int(fields.phone_lead)],
    phoneRepeat:PhoneIntervals[int(fields.phone_repeat)],urgency:LocalUrgencies[int(fields.urgency)],
    desktopEnabled:fields.desktop_enabled!=0,phoneEnabled:fields.phone_enabled!=0,
    sound:fields.sound!=0,allowDnd:fields.allow_dnd!=0)
  result.validate()

proc saveRemoteEditor() =
  let existing=state.remoteEdit.isSome
  if (existing and state.remoteEditStale) or (not existing and state.remoteCreateStale):return
  var fields:GtkRemoteForm
  if lc_gtk_remote_form_read(state.window,addr fields)==0:return
  if not existing and fields.collection>=cuint(state.collections.len):
    status("Choose a destination calendar.")
    return
  var form:RemoteForm
  try:form=readRemoteEditor(fields)
  except ValueError as err:
    status(if err.msg.len>0:err.msg elif state.scope==eventsView:
      "Enter a title, valid start, and an end after start."
      else:"Enter a title, start time and task length.")
    return
  if existing:
    let detail=state.remoteEdit.get()
    let prior=detail.scheduleForm.get()
    if form==prior:
      status("No changes to save.")
      return
    let request=ViewRequest(id:freshId(),scope:state.scope,verb:editMetadataView,
      editToken:detail.row.token,editRevision:detail.row.revision,title:form.summary,
      description:form.description,scheduleForm:some(form),confirmSchedule:true)
    discard encodeRequest(request)
    if prior.recurrence!=remoteOnce or form.recurrence!=remoteOnce or
        form.start!=prior.start or form.finish!=prior.finish or form.due!=prior.due:
      state.confirmation=some(request)
      let timingChanged=form.start!=prior.start or form.finish!=prior.finish or
        form.due!=prior.due or form.recurrence!=prior.recurrence
      status(if timingChanged and detail.linkedForm.isSome and
          (detail.linkedForm.get().desktopEnabled or detail.linkedForm.get().phoneEnabled):
        "Confirm the schedule change. Linked reminders will follow the new schedule."
        else:"Confirm the schedule change. Repeating items are edited as a full series.")
    else:dispatchRemoteEdit(request)
  else:
    var reminder=none(LinkPreferences)
    let tz=fields.zone.copyText(128 * 4).strip()
    try:
      let prefs=readLinkedPreferences(revision(0),zoneOverride=tz)
      if prefs.wantsDelivery:
        if state.source==calixCalendar and form.start.len==8:
          let sysTz=systemZone()
          if prefs.timezone!=sysTz:
            status("Local all-day event reminders must use your system time zone (" & sysTz & ").")
            return
        reminder=some(prefs)
    except ValueError:
      status("Choose a valid time zone and supported reminder settings.")
      return
    let request=ViewRequest(id:freshId(),scope:state.scope,source:state.source,verb:remoteCreateView,
      collectionToken:state.collections[int(fields.collection)].token,remoteForm:form,creationPreferences:reminder)
    discard encodeRequest(request)
    state.model.beginIndependentWrite(request.id)
    if not submit(request):writeFailure(request,true)

proc saveLinked() =
  if state.linkEditStale or state.linkEdit.isNone:return
  let bound=state.linkEdit.get()
  var prefs:LinkPreferences
  try:prefs=readLinkedPreferences(bound.linkedForm.get().expected)
  except ValueError:
    status("Choose a valid time zone and reminder settings.")
    return
  let request=ViewRequest(id:freshId(),scope:state.scope,verb:linkEditView,
    linkToken:bound.row.token,linkRowRevision:bound.row.revision,linkPreferences:prefs)
  discard encodeRequest(request)
  state.model.beginIndependentWrite(request.id)
  if not submit(request):writeFailure(request,true)

proc save() =
  if active() or fenced() or not editing() or state.confirmation.isSome or state.readOnly:return
  if not freshProjection() and not (state.manager and state.creating):
    status("Refresh before saving. Your draft is preserved.")
    return
  if state.linkEdit.isSome:
    saveLinked()
    return
  if state.remoteEdit.isSome or (state.creating and not state.manager):
    saveRemoteEditor()
    return
  if localFormOpen():
    var form:LocalForm
    try:form=readCreation()
    except ValueError:
      state.inputInvalid=true
      status("Enter a title, valid YYYY-MM-DDTHH:MM:SS, named time zone and supported options.")
      return
    if state.creating:
      let request=ViewRequest(id:freshId(),scope:localRemindersView,verb:localCreateView,form:form)
      discard encodeRequest(request)
      state.model.beginIndependentWrite(request.id)
      if not submit(request):writeFailure(request,true)
    elif not state.localEditStale and dirty():
      let bound=state.localEdit.get()
      let original=bound.localForm.get()
      if form.paused!=original.paused:
        status("Pause state is managed separately.")
        return
      let reschedule=not sameFormSchedule(form,original)
      let request=ViewRequest(id:freshId(),scope:localRemindersView,verb:localEditFormView,
        form:form,formToken:bound.row.token,formRevision:bound.row.revision,reschedule:reschedule)
      discard encodeRequest(request)
      if reschedule:
        state.confirmation=some(request)
        status("Replace this reminder's schedule with a new occurrence? Prior receipts and pause state are retained.")
      else:dispatchLocalEdit(request)
    return
  changeInput()
  if state.inputInvalid:return
  let id=freshId()
  let draft=state.model.draft().get()
  let request=ViewRequest(id:id,scope:state.scope,verb:editMetadataView,editToken:draft.token,
    editRevision:draft.revision,title:draft.title,description:draft.description)
  discard encodeRequest(request) # Validate before freezing the model.
  discard state.model.beginEditWrite(id)
  if not submit(request):writeFailure(request,true)

proc dispatchChange(request:ViewRequest) =
  discard encodeRequest(request)
  state.model.beginRowWrite(request.id,request.changeToken,request.changeRevision)
  if not submit(request):writeFailure(request,true)

proc requestChange(action:LocalViewAction) =
  if active() or fenced() or editing() or state.confirmation.isSome or state.readOnly or not freshProjection():return
  let row=selectedRow()
  if row.isNone or not row.get().editable:return
  if not state.manager:
    if not hasDetail() or action notin {completeItem,cancelItem}:return
    if state.detail.get().scheduleForm.isSome and state.detail.get().scheduleForm.get().recurrence!=remoteOnce and
        (state.source==fruuxCalendar or action==completeItem):return
    if action==completeItem and (row.get().kind!=taskRow or row.get().state!=currentRow):return
    state.confirmation=some(ViewRequest(id:freshId(),scope:state.scope,verb:remoteChangeView,
      changeToken:row.get().token,changeRevision:row.get().revision,change:action))
    status((if action==completeItem:"Complete " else:"Delete ") & row.get().title &
      (if state.source!=fruuxCalendar:"? Confirm to apply this local change."
       else:"? Confirm to apply this online change. Linked reminders will be retired."))
    return
  if state.scope!=localRemindersView:return
  if action==pauseItem and row.get().state!=currentRow:return
  if action==resumeItem and row.get().state!=pausedRow:return
  if action in {completeItem,cancelItem} and row.get().state notin {currentRow,pausedRow}:return
  let request=ViewRequest(id:freshId(),scope:localRemindersView,verb:localChangeView,
    changeToken:row.get().token,changeRevision:row.get().revision,change:action)
  if action in {completeItem,cancelItem}:
    state.confirmation=some(request)
    status((if action==completeItem:"Complete " else:"Cancel ") &
      row.get().title & "? Confirm to stop future occurrences.")
  else:dispatchChange(request)

proc requestGlobalPause(paused:bool) =
  if active() or fenced() or editing() or state.confirmation.isSome or
      state.scope notin {localRemindersView,linkedRemindersView} or state.control.isNone:return
  let control=state.control.get()
  if control.globalPaused==paused:return
  let request=ViewRequest(id:freshId(),scope:state.scope,verb:localPauseView,
    pauseValue:paused,controlRevision:control.revision)
  discard encodeRequest(request)
  state.model.beginIndependentWrite(request.id)
  if not submit(request):writeFailure(request,true)

# Compute fixed display labels once at compile time from the authoritative
# reminder vocabularies. No runtime formatting or per-label C heap copies.
const
  desktopLeadLabels = block:
    var labels: array[LeadMinutes.len,string]
    for i in 0..<LeadMinutes.len:
      let value = LeadMinutes[i]
      labels[i] = if value==0: "At scheduled time" else: $value & " minutes before"
    labels
  phoneLeadLabels = block:
    var labels: array[PhoneLeadMinutes.len,string]
    for i in 0..<PhoneLeadMinutes.len:
      labels[i] = $PhoneLeadMinutes[i] & " minutes before"
    labels
  repeatLabels = block:
    var labels: array[PhoneIntervals.len,string]
    for i in 0..<PhoneIntervals.len:
      let value = PhoneIntervals[i]
      labels[i] = if value==0: "Once" else: "Every " & $value & " minutes"
    labels
  localLeadLabels = block:
    var labels: array[LocalLeadMinutes.len,string]
    for i in 0..<LocalLeadMinutes.len:
      let value = LocalLeadMinutes[i]
      labels[i] = if value==0: "At due time" else: $value & " minutes before"
    labels
  urgencyLabels = ["Low","Normal","Critical"]

template fillFixedLabels(values, vector: untyped) =
  # Only used with immutable constant string arrays. GTK copies synchronously;
  # the strings live in static storage and the null-terminated vector on stack.
  for labelIndex in low(values)..high(values):
    vector[ord(labelIndex)-ord(low(values))] = borrowText(values[labelIndex].cstring)
  vector[values.len] = borrowText(nil)

template fixedChoice(choices, requested: untyped): cuint =
  block:
    let wanted = requested
    var found = -1
    for choiceIndex in low(choices)..high(choices):
      if choices[choiceIndex]==wanted:
        found = ord(choiceIndex)-ord(low(choices))
        break
    if found<0: raise newException(ValueError,"unsupported calendar option")
    cuint(found)

proc setupLinkedOptions() =
  var desktop:array[desktopLeadLabels.len+1,BorrowedText]
  var phone:array[phoneLeadLabels.len+1,BorrowedText]
  var repeats:array[repeatLabels.len+1,BorrowedText]
  var urgency:array[urgencyLabels.len+1,BorrowedText]
  fillFixedLabels(desktopLeadLabels,desktop)
  fillFixedLabels(phoneLeadLabels,phone)
  fillFixedLabels(repeatLabels,repeats)
  fillFixedLabels(urgencyLabels,urgency)
  lc_gtk_link_options(state.window,addr desktop[0],addr phone[0],addr repeats[0],addr urgency[0])

proc loadLinkedPreferences(prefs:LinkPreferences) =
  var fields=GtkLinkForm(zone:borrowText(prefs.timezone.cstring),
    desktop_lead:fixedChoice(LeadMinutes,prefs.desktopLead),desktop_repeat:fixedChoice(DesktopIntervals,prefs.desktopRepeat),
    phone_lead:fixedChoice(PhoneLeadMinutes,prefs.phoneLead),
    phone_repeat:fixedChoice(PhoneIntervals,prefs.phoneRepeat),urgency:fixedChoice(LocalUrgencies,prefs.urgency),
    desktop_enabled:cbool(prefs.desktopEnabled),phone_enabled:cbool(prefs.phoneEnabled),
    sound:cbool(prefs.sound),allow_dnd:cbool(prefs.allowDnd))
  lc_gtk_link_load(state.window,addr fields)

proc startLinkedEdit() =
  if active() or fenced() or editing() or state.readOnly or not hasDetail():return
  let detail=state.detail.get()
  if detail.linkedForm.isNone:return
  let prefs=detail.linkedForm.get()
  state.linkEdit=some(detail)
  state.linkEditStale=false
  state.inputDirty=false
  state.inputInvalid=false
  lc_gtk_fields(state.window,detail.row.title.cstring,detail.description.cstring)
  loadLinkedPreferences(prefs)
  status("Choose reminder channels and timing, then save.")

proc setupCreationOptions() =
  var leads:array[localLeadLabels.len+1,BorrowedText]
  var recurrences:array[RecurrenceLabels.len+1,BorrowedText]
  var urgencies:array[urgencyLabels.len+1,BorrowedText]
  fillFixedLabels(localLeadLabels,leads)
  fillFixedLabels(RecurrenceLabels,recurrences)
  fillFixedLabels(urgencyLabels,urgencies)
  lc_gtk_form_options(state.window,addr leads[0],addr recurrences[0],addr urgencies[0])

proc startLocalEdit(detail:DetailProjection) =
  if active() or fenced() or editing() or state.scope!=localRemindersView or
      detail.localForm.isNone or not detail.row.editable:return
  let form=detail.localForm.get()
  let leadIndex = fixedChoice(LocalLeadMinutes,form.leadMinutes)
  let urgencyIndex = fixedChoice(LocalUrgencies,form.urgency)
  let offset=if form.offset.isSome:formatOffset(form.offset.get()) else:""
  var native=GtkForm(civil:borrowText(form.civil.cstring),zone:borrowText(form.timezone.cstring),offset:borrowText(offset.cstring),
    lead:cuint(leadIndex),recurrence:cuint(ord(form.recurrence)),urgency:cuint(urgencyIndex),
    sound:cbool(form.sound),allow_dnd:cbool(form.allowDnd),paused:cbool(form.paused))
  state.localEdit=some(detail)
  state.localEditStale=false
  state.inputDirty=false
  state.inputInvalid=false
  lc_gtk_fields(state.window,form.title.cstring,form.body.cstring)
  lc_gtk_form_load(state.window,addr native)
  status("Editing reminder.")

proc captureCreateDraft():Option[PendingCreateDraft] =
  if state.window==nil or state.manager or not state.creating:return
  var rf:GtkRemoteForm
  var lf:GtkLinkForm
  if lc_gtk_remote_form_read(state.window,addr rf)==0 or lc_gtk_link_read(state.window,addr lf)==0:return
  let bodyPtr=lc_gtk_description(state.window)
  var body=""
  if bodyPtr!=nil:
    body = $bodyPtr
    lc_gtk_free(bodyPtr)
  some(PendingCreateDraft(
    title:lc_gtk_title(state.window).copyText(4096 * 4),
    description:body,
    location:rf.location.copyText(4096 * 4),
    start:rf.start.copyText(20 * 4),
    finish:rf.finish.copyText(20 * 4),
    due:rf.due.copyText(20 * 4),
    zone:rf.zone.copyText(128 * 4),
    recurrence:rf.recurrence,
    duration:rf.duration,
    desktopLead:lf.desktop_lead,
    desktopRepeat:lf.desktop_repeat,
    phoneLead:lf.phone_lead,
    phoneRepeat:lf.phone_repeat,
    urgency:lf.urgency,
    desktopEnabled:lf.desktop_enabled!=0,
    phoneEnabled:lf.phone_enabled!=0,
    sound:lf.sound!=0,
    allowDnd:lf.allow_dnd!=0,
    dirty:state.inputDirty))

proc startCreation() {.raises: [CatchableError].} =
  if active() or fenced() or editing() or state.confirmation.isSome or state.readOnly:return
  let defaultZone=systemZone()
  if not state.manager:
    if not freshProjection() or state.collections.len==0:
      status(if state.source==fruuxCalendar:
        "Online · Fruux has no writable calendar ready. Refresh or switch to Local."
        else:"Refresh to discover writable calendars.")
      return
    state.model.clearSelection()
    state.detail=none(DetailProjection)
    state.creating=true
    state.remoteCreateStale=false
    state.inputDirty=false
    state.inputInvalid=false
    state.notice=""
    lc_gtk_fields(state.window,"","")
    # The collection projection owns these strings throughout this synchronous
    # GTK copy. Build only the pointer vector, not another string inventory.
    var labels=newSeq[BorrowedText](state.collections.len+1)
    for i in 0..<state.collections.len:
      labels[i]=borrowText(state.collections[i].name.cstring)
    labels[^1]=borrowText(nil)
    lc_gtk_remote_reset(state.window,addr labels[0],defaultZone.cstring)
    var prefs=preferences(none(LinkRecord))
    prefs.timezone=defaultZone
    loadLinkedPreferences(prefs)
    if state.pendingDraft.isSome:
      let d=state.pendingDraft.get()
      state.pendingDraft=none(PendingCreateDraft)
      lc_gtk_fields(state.window,d.title.cstring,d.description.cstring)
      let restoredZone=if d.zone.len>0:d.zone else:defaultZone
      var rf=GtkRemoteForm(location:borrowText(d.location.cstring),start:borrowText(d.start.cstring),
        finish:borrowText(d.finish.cstring),due:borrowText(d.due.cstring),zone:borrowText(restoredZone.cstring),
        recurrence:d.recurrence,duration:(if d.duration>0:d.duration else:25.cuint))
      lc_gtk_remote_load(state.window,addr rf)
      var lf=GtkLinkForm(zone:borrowText(restoredZone.cstring),
        desktop_lead:d.desktopLead,desktop_repeat:d.desktopRepeat,
        phone_lead:d.phoneLead,phone_repeat:d.phoneRepeat,urgency:d.urgency,
        desktop_enabled:cbool(d.desktopEnabled),phone_enabled:cbool(d.phoneEnabled),
        sound:cbool(d.sound),allow_dnd:cbool(d.allowDnd))
      lc_gtk_link_load(state.window,addr lf)
      state.inputDirty=d.dirty
    showRows()
    status(if state.source==fruuxCalendar:"Creating in Online · Fruux."
      else:"Creating in Local.")
    controls()
    if state.window!=nil:lc_gtk_focus_title(state.window)
    return
  if state.scope!=localRemindersView:
    state.scope=localRemindersView
    state.filter=allLocal
    lc_gtk_local_filter(state.window,cuint(ord(allLocal)),1)
    state.model=initPresentation()
    state.control=none(ReminderControl)
    state.bulk=none(LocalBulkReview)
    lc_gtk_scope(state.window,scopeIndex())
    showRows()
  state.model.clearSelection()
  state.detail=none(DetailProjection)
  state.creating=true
  state.notice=""
  state.inputDirty=false
  state.inputInvalid=false
  lc_gtk_fields(state.window,"","")
  lc_gtk_form_reset(state.window,defaultZone.cstring)
  status("Enter a new standalone reminder.")
  controls()
  if state.window!=nil:lc_gtk_focus_title(state.window)

proc clearDetail() =
  state.detail=none(DetailProjection)
  if not editing():showFields()

proc dispatchBulk(request:ViewRequest) =
  if active() or fenced() or editing() or state.scope!=localRemindersView:return
  discard encodeRequest(request)
  state.model.beginIndependentWrite(request.id)
  if not submit(request):writeFailure(request,true)

proc requestBulk() =
  if active() or fenced() or editing() or state.confirmation.isSome or
      state.scope!=localRemindersView or state.bulk.isNone:return
  let review=state.bulk.get()
  if review.count==0:return
  state.confirmation=some(ViewRequest(id:freshId(),scope:localRemindersView,verb:localBulkView,bulk:review))
  let operation=if review.action==clearPausedItems:
    "Cancel and archive all " & $review.count & " reviewed paused reminders, including paused recurring reminders?"
    else:"Archive all " & $review.count & " reviewed expired or delivered one-shot reminders?"
  status(operation & " This applies to the whole reviewed category, not just search matches.")

proc showFilter() =
  lc_gtk_local_filter(state.window,cuint(ord(state.filter)),cbool(state.scope==localRemindersView))

proc switchScope(scope:ViewScope; filter:LocalFilter = allLocal; manual = true) =
  if active() or fenced() or editing() or state.confirmation.isSome:
    lc_gtk_scope(state.window,scopeIndex())
    showFilter()
    status("Save or cancel your changes before switching views.")
    return
  let wanted=if scope==localRemindersView:filter else:allLocal
  if scope!=state.scope or wanted!=state.filter:
    if manual:
      # An intentional navigation supersedes a pending launch-to-create.
      state.createRemoteOnRefresh=false
      state.pendingDraft=none(PendingCreateDraft)
      state.notice=""
      state.readOnly=false
    state.collections.setLen(0)
    state.scope=scope
    if not state.manager and state.source!=fruuxCalendar:
      state.source=if scope==eventsView:calixCalendar else:localCalendar
    state.filter=wanted
    state.control=none(ReminderControl)
    state.bulk=none(LocalBulkReview)
    state.model=initPresentation()
    state.detail=none(DetailProjection)
    showRows()
    showFields()
  lc_gtk_scope(state.window,scopeIndex())
  showFilter()
  refresh()

proc resetSource(source:CalendarSource) =
  if source==state.source:return
  # Never retain rows, collection tokens, drafts or revisions from a different
  # authority. Even a failed online refresh cannot display a local result.
  state.source=source
  state.model=initPresentation()
  state.detail=none(DetailProjection)
  state.control=none(ReminderControl)
  state.bulk=none(LocalBulkReview)
  state.collections.setLen(0)
  state.createRemoteOnRefresh=false
  state.notice=""
  lc_gtk_source(state.window,cuint(source!=fruuxCalendar))
  showRows()
  showFields()

proc switchSource(source:CalendarSource) =
  if state.manager:return
  if source==state.source:return
  if not sourceSwitchAllowed(state.manager,active(),fenced(),state.confirmation.isSome,
      editing(),state.creating,dirty()):
    lc_gtk_source(state.window,cuint(state.source!=fruuxCalendar))
    status("Save or cancel your changes before switching calendars.")
    return
  # The source may be chosen during creation or while discovery has failed.
  # Never transfer an item or collection token across authorities, while
  # preserving typed text fields and the user's explicit intent to create.
  let create=state.creating or state.createRemoteOnRefresh
  let carried=if state.creating:captureCreateDraft() else:state.pendingDraft
  state.creating=false
  state.remoteCreateStale=false
  state.inputDirty=false
  state.inputInvalid=false
  resetSource(source)
  state.pendingDraft=if create:carried else:none(PendingCreateDraft)
  state.createRemoteOnRefresh=create
  refresh()

proc extensionDone(code:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].} =
  if not state.extensionPending:return
  let app=state.app
  defer:lc_gtk_release(app)
  state.extensionPending=false
  try:
    if code==0 and not output.absent and length>0 and length<=csize_t(ExtensionOutputLimit):
      let raw=output.copyBytes(int(length))
      let candidate=decodeExtensionPreferences(raw)
      state.preferences=candidate
      showRows()
      status("Sort preferences applied.")
    elif code==1:
      state.preferences=ExtensionPreferences()
      showRows()
      status("No presentation.lua found. Default ordering restored.")
    elif code == -4097:
      state.extensionBlocked=true
      status("Sort worker cleanup could not be confirmed. Restart before evaluating another script.")
    else:status("Sort extension unavailable or refused. Existing ordering retained.")
  except CatchableError:
    status("Invalid sort preference. Existing ordering retained.")
  finally:
    try:controls()
    except CatchableError:
      if state.window!=nil:
        lc_gtk_status(state.window,"Interface update failed.",cbool(active()))

proc requestExtension() =
  if active() or fenced() or editing() or state.confirmation.isSome:return
  if state.extensionBlocked:
    status("Sort worker unavailable until application restart.")
    return
  state.extensionPending=true
  lc_gtk_hold(state.app)
  if not startExtensionEvaluation(state.home,extensionDone):
    state.extensionPending=false
    lc_gtk_release(state.app)
    status("Unable to start sort evaluation.")
  else:status("Applying sort preferences…")
  controls()

proc event(action:cint; value:BorrowedText; data:pointer) {.cdecl, raises: [].} =
  try:
    if state.window==nil:return
    if state.confirmation.isSome and action!=14.cint and action!=15.cint:return
    case action
    of 1:refresh()
    of 2:
      if not editing() and not active() and not fenced():
        let token = value.copyText(4096)
        if token.len==0:
          state.model.clearSelection()
          clearDetail()
        elif state.model.select(rowToken(token)):
          clearDetail()
          if freshProjection():
            requestDetail()
    of 3:
      requestDetail()
    of 4:
      if active() or fenced() or state.readOnly or not hasDetail():return
      let detail=state.detail.get()
      if not detail.row.editable:return
      if state.scope==localRemindersView:startLocalEdit(detail)
      elif detail.scheduleForm.isSome:
        let form=detail.scheduleForm.get()
        let itemZone=if detail.linkedForm.isSome and validZoneName(detail.linkedForm.get().timezone):
          detail.linkedForm.get().timezone else:systemZone()
        state.remoteEdit=some(detail)
        state.remoteEditStale=false
        state.inputDirty=false
        state.inputInvalid=false
        lc_gtk_fields(state.window,form.summary.cstring,form.description.cstring)
        let duration=if detail.row.kind==taskRow:taskDurationMinutes(form.start,form.due) else:0
        let startDisp=formatUtcForDisplay(form.start,itemZone)
        let finishDisp=formatUtcForDisplay(form.finish,itemZone)
        let dueDisp=formatUtcForDisplay(form.due,itemZone)
        var fields=GtkRemoteForm(location:borrowText(form.location.cstring),
          start:borrowText(startDisp.cstring),finish:borrowText(finishDisp.cstring),
          due:borrowText(dueDisp.cstring),zone:borrowText(itemZone.cstring),
          recurrence:cuint(ord(form.recurrence)),duration:cuint(duration))
        lc_gtk_remote_load(state.window,addr fields)
        status("Editing item.")
      else:
        state.model.beginEdit(detail.row.token,detail.row.revision,detail.description)
        state.inputDirty=false
        state.inputInvalid=false
        showFields()
        status("Editing item.")
    of 5:changeInput()
    of 6:save()
    of 7:
      if active() or fenced():return
      let wasLocal=localFormOpen()
      let stale=state.localEditStale or state.linkEditStale or state.remoteEditStale
      state.remoteEdit=none(DetailProjection)
      state.remoteEditStale=false
      state.linkEdit=none(DetailProjection)
      state.linkEditStale=false
      state.creating=false
      state.remoteCreateStale=false
      state.createRemoteOnRefresh=false
      state.pendingDraft=none(PendingCreateDraft)
      state.localEdit=none(DetailProjection)
      state.localEditStale=false
      state.model.discardDraft()
      state.inputDirty=false
      state.inputInvalid=false
      if stale:
        state.detail=none(DetailProjection)
        showRows()
      showFields()
      status("Cancelled.")
      if wasLocal:refresh()
    of 8:
      if not active() and state.model.needsRecovery() and state.model.pendingWrite().isSome:
        let request=ViewRequest(id:freshId(),scope:state.scope,verb:recoverView,
          operation:state.model.pendingWrite().get())
        if not submit(request):writeFailure(request,true)
    of 9:
      let index=value.copyText(32)
      if state.manager:
        if index=="0":switchScope(localRemindersView)
        elif index=="1":switchScope(linkedRemindersView)
      else:
        case index
        of "0":switchScope(eventsView)
        of "1":switchScope(pendingTasksView)
        of "2":switchScope(allTasksView)
        else:discard
    of 10:requestChange(pauseItem)
    of 11:requestChange(resumeItem)
    of 12:requestChange(completeItem)
    of 13:requestChange(cancelItem)
    of 14:
      if state.confirmation.isSome:
        let request=state.confirmation.get()
        state.confirmation=none(ViewRequest)
        if request.verb==localEditFormView:dispatchLocalEdit(request)
        elif request.verb==editMetadataView:dispatchRemoteEdit(request)
        elif request.verb in {localChangeView,remoteChangeView}:dispatchChange(request)
        elif request.verb==localBulkView:dispatchBulk(request)
    of 15:
      state.confirmation=none(ViewRequest)
      status(if localFormOpen():"Confirmation cancelled. Draft preserved." else:"Item unchanged.")
    of 16:requestGlobalPause(true)
    of 17:requestGlobalPause(false)
    of 18:startCreation()
    of 19:
      if state.scope==localRemindersView and not value.absent:
        let raw=value.copyText(32)
        if raw.len==1 and raw[0] in {'0'..'9'}:
          let index=ord(raw[0])-ord('0')
          if index<=ord(high(LocalFilter)):switchScope(localRemindersView,LocalFilter(index))
    of 20:requestBulk()
    of 21:requestExtension()
    of 22:startLinkedEdit()
    of 23:
      if not state.manager and not value.absent:
        case value.copyText(32)
        of "0":switchSource(fruuxCalendar)
        of "1":switchSource(if state.scope==eventsView:calixCalendar else:localCalendar)
        else:discard
    else:discard
    controls()
  except CatchableError:
    status("Action unavailable. Review the current selection and draft.")
    controls()

proc closing(data:pointer):cint {.cdecl, raises: [].} =
  if not windowCloseAllowed(state.manager,active(),fenced(),dirty(),state.confirmation.isSome):
    status(if active() or fenced():"Wait for the operation or check its outcome before closing."
           else:"Finish or cancel the reminder changes before closing.")
    return 1
  # Events and Tasks do not retain an unsaved draft or confirmation on close.
  # The removed callback clears transient state; no mutation is submitted.
  0

proc removed(window:pointer) {.cdecl, raises: [].} =
  if state.window==window:
    state.window=nil
    if not active() and not fenced():
      state.model=initPresentation()
      state.detail=none(DetailProjection)
      state.confirmation=none(ViewRequest)
      state.control=none(ReminderControl)
      state.bulk=none(LocalBulkReview)
      state.creating=false
      state.remoteCreateStale=false
      state.createRemoteOnRefresh=false
      state.pendingDraft=none(PendingCreateDraft)
      state.collections.setLen(0)
      state.localEdit=none(DetailProjection)
      state.localEditStale=false
      state.remoteEdit=none(DetailProjection)
      state.remoteEditStale=false
      state.linkEdit=none(DetailProjection)
      state.linkEditStale=false
      state.inputDirty=false
      state.inputInvalid=false

proc launch(app:pointer; argc:cint; argv:cstringArray):cint {.cdecl, raises: [].} =
  var created=false
  try:
    var routed:WindowRoute
    if argc==0:
      routed=if state.manager:route(managerDefault) else:route(eventManage)
    else:
      if argc notin 2..3:return 64
      var args:seq[string]
      for i in 1..<int(argc):args.add($argv[i])
      routed=parseLaunch(args)
    if routed.manager!=state.manager:return 64
    state.app=app
    if state.window==nil:
      state.window=lc_gtk_window(app,cbool(state.manager),event,closing,nil)
      if state.window==nil:return 1
      created=true
      state.model=initPresentation()
      state.scope=routed.scope
      if not state.manager and state.source!=fruuxCalendar:
        state.source=if state.scope==eventsView:calixCalendar else:localCalendar
      state.filter=routed.filter
      state.readOnly=routed.readOnly
      state.notice=routed.notice
      state.createRemoteOnRefresh=routed.createRemote
      setupLinkedOptions()
      if state.manager:
        setupCreationOptions()
        var labels:array[LocalFilterLabels.len+1,BorrowedText]
        fillFixedLabels(LocalFilterLabels,labels)
        lc_gtk_filter_options(state.window,addr labels[0])
      lc_gtk_scope(state.window,scopeIndex())
      lc_gtk_source(state.window,cuint(state.source!=fruuxCalendar))
      showFilter()
      if routed.createLocal:
        # Local creation needs no discovery. Initialize the actual form
        # and its controls before the first compositor map.
        startCreation()
      else:
        let message=routed.startupMessage()
        lc_gtk_startup(state.window,message.cstring)
        try:refresh()
        except CatchableError:
          status("Unable to initialize the calendar view. Refresh to retry.")
        if not active():lc_gtk_ready(state.window)
      controls()
      lc_gtk_present(state.window)
    else:
      lc_gtk_present(state.window)
      if active() or fenced() or editing() or state.confirmation.isSome:
        status("Finish the current operation before accepting another activation.")
      else:
        # Creation uses the explicitly selected source. Its collection is
        # refreshed by switchScope before any new form can be submitted.
        state.readOnly=routed.readOnly
        state.notice=routed.notice
        state.createRemoteOnRefresh=routed.createRemote
        if routed.createLocal:startCreation()
        else:switchScope(routed.scope,routed.filter,manual=false)
    controls()
    return 0
  except CatchableError:
    # Do not keep a partially built unmapped window alive. If a bounded
    # request was already admitted, its callback still owns completion.
    if created and state.window!=nil:
      if active() or fenced():lc_gtk_present(state.window)
      else:lc_gtk_destroy(state.window)
    return 1

proc main*():int =
  if getuid()==0 or getuid()!=geteuid():return 64
  try:
    let arguments=publicLaunchArgs(extractFilename(paramStr(0)),commandLineParams())
    let routed=parseLaunch(arguments)
    let account=discoverDesktopAccount()
    account.assertSessionOpen()
    let display=getEnv("WAYLAND_DISPLAY")
    if display=="bus" or display.len==0:return 64
    discard runtimeSocket(account,display)
    let bus=runtimeSocket(account,"bus")
    validateBusAddress(getEnv("DBUS_SESSION_BUS_ADDRESS"),bus)
    # Canonical runtime only; no CLI path, credential, service or fallback.
    putEnv("XDG_RUNTIME_DIR",account.runtime)
    # Calendar forms are CPU-rendered, independently of the compositor's
    # renderer policy. No EGL or DMA-BUF import is needed for this UI.
    # GTK negotiates server-side decorations with the Labwc compositor.
    # Do not install a client titlebar in the native view.
    putEnv("GTK_CSD","0")
    putEnv("GSK_RENDERER","cairo")
    putEnv("GDK_DISABLE","gl,vulkan,dmabuf")
    state.runtime=account.runtime
    state.home=account.home
    state.manager=routed.manager
    # Start offline; switching to Fruux is an explicit user choice.
    if not state.manager:state.source=if routed.scope==eventsView:calixCalendar else:localCalendar
    let id=if state.manager:"org.labwc.LocalReminders" else:"org.labwc.CalendarActions"
    var vector = @[getAppFilename()]
    vector.add(arguments)
    let argv=allocCStringArray(vector)
    defer:deallocCStringArray(argv)
    return int(lc_gtk_run(id.cstring,cint(vector.len),argv,launch,removed))
  except CatchableError:
    return 64

when isMainModule:quit(main())
