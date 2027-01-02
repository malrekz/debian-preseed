## Worker-only GIO adapter. No durable state, CalDAV, GTK or credentials.
import ./notification_wire

{.compile:"desktop_notify.c".}
{.push importc,cdecl,header:"\"desktop_notify.h\"".}
proc lc_notify_open(runtime:cstring; uid:uint32):pointer
proc lc_notify_close(handle:pointer)
proc lc_notify_watch(runtime:cstring; uid:uint32; parentFd:cint; deadline:int64):cint
proc lc_notify_watch_fixture():cint
proc lc_notify_readiness(handle:pointer; deadline:int64):cint
proc lc_notify_once(handle:pointer; title,body,urgency:cstring;
                    allowDnd:cint; deadline:int64):cint
{.pop.}

type DesktopNotifier* = object
  handle:pointer

proc close*(notifier:var DesktopNotifier) =
  if notifier.handle!=nil:lc_notify_close(notifier.handle)
  notifier.handle = nil
proc `=destroy`*(notifier: DesktopNotifier) {.raises: [].} =
  if notifier.handle != nil: lc_notify_close(notifier.handle)
proc `=copy`*(dest: var DesktopNotifier; source: DesktopNotifier)
  {.error: "Desktop notifier handles are move-only".}

proc openNotifier*(verifiedRuntime:string; uid:uint32):DesktopNotifier =
  if '\0' in verifiedRuntime:raise newException(ValueError,"invalid notification runtime")
  result.handle = lc_notify_open(verifiedRuntime.cstring,uid)

proc readiness*(notifier:var DesktopNotifier; deadline:int64):ProviderReadiness =
  case lc_notify_readiness(notifier.handle,deadline)
  of 0:providerReady
  of 2:dndActive
  of 3:dndUnknown
  else:providerUnavailable

proc notify*(notifier:var DesktopNotifier; command:NotificationCommand;
             deadline:int64):NotificationResult =
  validate(command)
  case lc_notify_once(notifier.handle,command.title.cstring,command.body.cstring,
      command.urgency.cstring,cint(command.allowDnd),deadline)
  of 0:notificationAccepted
  of 1:notificationNotSent
  else:notificationUnknown

proc watchReadiness*(runtime:string; uid:uint32; parentFd:cint; deadline:int64):int =
  if '\0' in runtime:return 1
  int(lc_notify_watch(runtime.cstring,uid,parentFd,deadline))

proc readinessWatchSelfTest*():bool = lc_notify_watch_fixture()!=0
