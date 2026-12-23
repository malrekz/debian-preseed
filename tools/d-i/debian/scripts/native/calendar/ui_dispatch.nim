## Coordinator UI connection dispatch. A lost response never rolls back
## a durable command. No implicit state owner, service activation or retry.
import std/options
import ../core/deadlines
import ./[identity,ui_endpoint,ui_contract,local_ui,local_runtime,journal_store,remote_ui,popup_projection]

type UiTurn* = object
  handled*,replySent*,stopRequired*,deferred*:bool

proc serveUi*(listener:var UiListener; catalog:var LocalUiCatalog;
              remote:var RemoteUiOwner; owner:var JournalOwner; index:var LocalIndex;
              trustedNetwork,home,runtime:string;
              cancel:cint = -1; sampleWall:proc():int64 = nil; enforceRoles=true; trustedCalix:string = ""):UiTurn =
  var peer=listener.accept()
  if peer.kind!=acceptedPeer:return
  let role=peer.connection.peerRole()
  if role==unknownUiPeer and enforceRoles:
    peer.connection.close()
    return
  var request:ViewRequest
  try:
    let raw=peer.connection.receiveRequest(deadlineAfter(2000),cancel)
    if role==popupUiPeer:
      let popup=popup_projection.decodeRequest(raw)
      result.handled=true
      let started=remote.startPopupRead(peer.connection,owner,popup,trustedNetwork,home,runtime,cancel,trustedCalix)
      result.deferred=started.deferred
      result.replySent=started.replySent
      result.stopRequired=remote.needsStop()
      peer.connection.close()
      return
    request=ui_contract.decodeRequest(raw)
  except CatchableError:
    peer.connection.close()
    return
  result.handled=true
  try:
    if request.source==calixCalendar:
      let started=remote.startCalix(peer.connection,owner,request,trustedCalix,home,runtime,cancel)
      result.deferred=started.deferred
      result.replySent=started.replySent
      result.stopRequired=remote.needsStop()
      return
    if request.source==localCalendar:
      # The old private event store is not a user-visible local calendar.
      # Preserve its existing data and internal fixture path, but only real
      # task records may use this source at the installed UI endpoint.
      if enforceRoles and request.scope==eventsView:
        peer.connection.close()
        return
      if request.verb in {editMetadataView,remoteCreateView,remoteChangeView}:remote.invalidateLocalPopup()
      let now=if request.verb in {linkEditView,remoteCreateView,editMetadataView} and sampleWall!=nil:sampleWall() else: -1'i64
      let outcome=owner.handleLocalCalendarUi(request,now)
      result.stopRequired=outcome.stopRequired
      result.replySent=peer.connection.sendResponse(outcome.response,deadlineAfter(3000),cancel)
      return
    if request.verb==linkEditView:
      if request.scope==linkedRemindersView:
        let record=owner.resolveLinked(request.linkToken,request.linkRowRevision)
        if record.isSome and record.get().identity.isCalixIdentity:
          let started=remote.startCalix(peer.connection,owner,request,trustedCalix,home,runtime,cancel)
          result.deferred=started.deferred
          result.replySent=started.replySent
          result.stopRequired=remote.needsStop()
          return
        if record.isSome and record.get().identity.isLocalCalendarIdentity:
          let now=if sampleWall!=nil:sampleWall() else: -1'i64
          let outcome=owner.handleLocalLinkEdit(request,now)
          result.stopRequired=outcome.stopRequired
          result.replySent=peer.connection.sendResponse(outcome.response,deadlineAfter(3000),cancel)
          return
      let started=remote.startLinkEdit(peer.connection,owner,request,trustedNetwork,home,runtime,cancel)
      result.deferred=started.deferred
      result.replySent=started.replySent
      result.stopRequired=remote.needsStop()
      return
    if request.scope==linkedRemindersView:
      let outcome=owner.handleLinkedUi(request)
      result.stopRequired=outcome.stopRequired
      result.replySent=peer.connection.sendResponse(outcome.response,deadlineAfter(3000),cancel)
      return
    if trustedNetwork.len>0 and remoteScope(request.scope):
      if request.verb==recoverView:
        result.replySent=peer.connection.sendResponse(remoteRecovery(owner,request),
          deadlineAfter(1000),cancel)
        return
      if request.verb in {listView,detailView,editMetadataView,remoteChangeView,remoteCreateView}:
        let started=if request.verb in {editMetadataView,remoteChangeView,remoteCreateView}:
          remote.startRemoteMutation(peer.connection,owner,request,trustedNetwork,home,runtime,cancel)
          else:remote.startRemoteRead(peer.connection,request,trustedNetwork,home,runtime,cancel)
        result.deferred=started.deferred
        result.replySent=started.replySent
        result.stopRequired=remote.needsStop()
        return
    let needsWall=request.verb in {listView,localBulkView} or (request.verb==localEditFormView and request.reschedule)
    let now=if needsWall and sampleWall!=nil:sampleWall() else: -1'i64
    let outcome=catalog.handleLocalUi(owner,index,request,now)
    result.stopRequired=outcome.stopRequired
    result.replySent=peer.connection.sendResponse(outcome.response,deadlineAfter(3000),cancel)
  except CatchableError:
    result.stopRequired=true
  finally:peer.connection.close()

proc serveLocalUi*(listener:var UiListener; catalog:var LocalUiCatalog;
                   owner:var JournalOwner; index:var LocalIndex;
                   cancel:cint = -1; sampleWall:proc():int64 = nil):UiTurn =
  # Sequential fixture wrapper: remote reads disabled.
  var remote:RemoteUiOwner
  result=serveUi(listener,catalog,remote,owner,index,"","","",cancel,sampleWall,enforceRoles=false)
