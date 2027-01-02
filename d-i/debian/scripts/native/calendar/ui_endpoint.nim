## Socket-activated coordinator endpoint. One bounded command per admitted
## peer. The systemd unit owns the filesystem object; no bind/unlink here.
import std/os
import posix
import ./[private_worker,ui_contract]

{.compile:"ui_endpoint.c".}
{.push importc,cdecl,header:"\"ui_endpoint.h\"".}
proc lc_ui_listener_adopt(fd:cint; runtime:cstring; uid:uint32):pointer
proc lc_ui_listener_fd(listener:pointer):cint
proc lc_ui_listener_verify(listener:pointer):cint
proc lc_ui_listener_close(listener:pointer)
proc lc_ui_listener_accept(listener:pointer):cint
proc lc_ui_peer_role(fd:cint):cint
{.pop.}
{.push importc,cdecl,header:"\"private_worker.h\"".}
proc lc_frame_send(fd,pidfd,cancel:cint; data:cstring; length:csize_t; deadline:int64):cint
proc lc_frame_receive(fd,pidfd,cancel:cint; limit:csize_t; deadline:int64;
                      data:ptr cstring; length:ptr csize_t):cint
proc lc_frame_free(data:cstring)
{.pop.}

type
  UiListener* = object
    handle:pointer
  UiConnection* = object
    handle:cint
  UiPeerRole* = enum unknownUiPeer,popupUiPeer,fullUiPeer
  AcceptKind* = enum acceptedPeer,noPendingPeer,rejectedPeer
  AcceptedUi* = object
    kind*:AcceptKind
    connection*:UiConnection

proc close*(listener:var UiListener) =
  if listener.handle!=nil:lc_ui_listener_close(listener.handle)
  listener.handle=nil
proc `=destroy`*(listener: UiListener) {.raises: [].} =
  if listener.handle != nil: lc_ui_listener_close(listener.handle)
proc `=copy`*(dest: var UiListener; source: UiListener)
  {.error: "UI listeners are move-only".}

proc close*(connection:var UiConnection) =
  if connection.handle>0:discard posix.close(connection.handle-1)
  connection.handle=0
proc `=destroy`*(connection: UiConnection) {.raises: [].} =
  if connection.handle > 0: discard posix.close(connection.handle - 1)
proc `=copy`*(dest: var UiConnection; source: UiConnection)
  {.error: "UI connections are move-only".}

proc adoptUiListener*(fd:cint; verifiedRuntime:string; uid:uint32):UiListener =
  ## On failure ownership remains with the caller.
  if '\0' in verifiedRuntime:raise newException(ValueError,"invalid calendar listener")
  result.handle=lc_ui_listener_adopt(fd,verifiedRuntime.cstring,uid)
  if result.handle==nil:raise newException(IOError,"calendar listener identity rejected")

proc activatedUiListener*(verifiedRuntime:string; uid:uint32):UiListener =
  ## Exactly one named systemd activation FD. Consume activation variables.
  if getEnv("LISTEN_PID") != $getpid() or getEnv("LISTEN_FDS")!="1" or
      getEnv("LISTEN_FDNAMES")!="calendar-ui":
    raise newException(IOError,"calendar socket activation missing")
  result=adoptUiListener(3,verifiedRuntime,uid)
  for key in ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"]:delEnv(key)

proc descriptor*(listener:var UiListener):cint =
  if listener.handle==nil or lc_ui_listener_verify(listener.handle)==0:
    raise newException(IOError,"calendar listener no longer verified")
  lc_ui_listener_fd(listener.handle)

proc accept*(listener:var UiListener):AcceptedUi =
  if listener.handle==nil:raise newException(IOError,"calendar listener closed")
  let fd=lc_ui_listener_accept(listener.handle)
  case fd
  of -2:result.kind=noPendingPeer
  of -3:result.kind=rejectedPeer
  of -1:raise newException(IOError,"calendar listener verification failed")
  else:
    if fd<0:raise newException(IOError,"calendar listener accept failed")
    result.kind=acceptedPeer
    result.connection.handle=fd+1

proc peerRole*(connection:var UiConnection):UiPeerRole =
  if connection.handle<=0:return unknownUiPeer
  case lc_ui_peer_role(connection.handle-1)
  of 1:popupUiPeer
  of 2:fullUiPeer
  else:unknownUiPeer

proc receiveRequest*(connection:var UiConnection; deadline:int64; cancel:cint = -1):string =
  if connection.handle<=0:raise newException(IOError,"calendar peer closed")
  var data:cstring
  var length:csize_t
  defer:lc_frame_free(data)
  if lc_frame_receive(connection.handle-1,-1,cancel,csize_t(UiRequestLimit),deadline,
      addr data,addr length)!=0 or data==nil or length==0 or length>csize_t(UiRequestLimit):
    connection.close()
    raise newException(IOError,"calendar request frame rejected")
  result=newString(int(length))
  copyMem(addr result[0],data,result.len)

proc sendResponse*(connection:var UiConnection; response:string; deadline:int64;
                   cancel:cint = -1):bool =
  if connection.handle<=0 or response.len notin 1..UiResponseLimit:return false
  result=lc_frame_send(connection.handle-1,-1,cancel,response.cstring,
    csize_t(response.len),deadline)==0
  connection.close()
