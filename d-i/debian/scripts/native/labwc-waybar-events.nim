# Native GIO asynchronous Waybar reader. No notification bodies, process
# spawning, control methods or persistent cache files are used.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Waybar D-Bus target".}
import std/[os, posix]
include events_contract

type
  ConstCString {.importc: "const char*".} = cstring
  VariantText = distinct ConstCString
  GObject {.importc: "GObject", header: "<gio/gio.h>", incompleteStruct.} = object
  GAsyncResult {.importc: "GAsyncResult", header: "<gio/gio.h>", incompleteStruct.} = object
  GDBusConnection {.importc: "GDBusConnection", header: "<gio/gio.h>", incompleteStruct.} = object
  GCancellable {.importc: "GCancellable", header: "<gio/gio.h>", incompleteStruct.} = object
  GVariant {.importc: "GVariant", header: "<glib.h>", incompleteStruct.} = object
  GVariantType {.importc: "GVariantType", header: "<glib.h>", incompleteStruct.} = object
  GError {.importc: "GError", header: "<glib.h>", incompleteStruct.} = object
  GMainLoop {.importc: "GMainLoop", header: "<glib.h>", incompleteStruct.} = object
  GMainContext {.importc: "GMainContext", header: "<glib.h>", incompleteStruct.} = object
  SourceFn = proc(data: pointer): cint {.cdecl, raises: [].}
  AsyncFn = proc(source: ptr GObject, res: ptr GAsyncResult, data: pointer) {.cdecl, raises: [].}
  SignalFn = proc(eventKind: cint, parameters: ptr GVariant) {.cdecl, raises: [].}
  ClosedFn = proc(connection: ptr GDBusConnection, vanished: cint, error: ptr GError,
                  data: pointer) {.cdecl, raises: [].}

{.push importc, header: "<gio/gio.h>".}
proc g_main_loop_new(context: ptr GMainContext, running: cint): ptr GMainLoop
proc g_main_loop_run(loop: ptr GMainLoop)
proc g_main_loop_quit(loop: ptr GMainLoop)
proc g_main_loop_unref(loop: ptr GMainLoop)
proc g_main_context_default(): ptr GMainContext
proc g_main_context_find_source_by_id(context: ptr GMainContext, id: cuint): pointer
proc g_source_remove(id: cuint): cint
proc g_timeout_add(interval: cuint, callback: SourceFn, data: pointer): cuint
proc g_timeout_add_seconds(interval: cuint, callback: SourceFn, data: pointer): cuint
proc g_cancellable_new(): ptr GCancellable
proc g_cancellable_cancel(cancel: ptr GCancellable)
proc g_object_unref(obj: pointer)
proc g_error_free(error: ptr GError)
proc g_free(value: pointer)
proc g_bus_get(kind: cint, cancel: ptr GCancellable, callback: AsyncFn, data: pointer)
proc g_bus_get_finish(res: ptr GAsyncResult, error: ptr ptr GError): ptr GDBusConnection
proc g_dbus_connection_set_exit_on_close(connection: ptr GDBusConnection, enabled: cint)
proc g_signal_handler_disconnect(instance: pointer, handler: culong)
proc g_dbus_connection_signal_unsubscribe(connection: ptr GDBusConnection, id: cuint)
proc g_dbus_connection_call(connection: ptr GDBusConnection,
      destination, path, iface, member: cstring, parameters: ptr GVariant,
      replyType: ptr GVariantType, flags, timeout: cint, cancel: ptr GCancellable,
      callback: AsyncFn, data: pointer)
proc g_dbus_connection_call_finish(connection: ptr GDBusConnection,
      res: ptr GAsyncResult, error: ptr ptr GError): ptr GVariant
proc g_dbus_error_get_remote_error(error: ptr GError): cstring
proc g_variant_type_new(signature: cstring): ptr GVariantType
proc g_variant_type_free(kind: ptr GVariantType)
proc g_variant_new(signature: cstring): ptr GVariant {.varargs.}
proc g_variant_get_size(value: ptr GVariant): csize_t
proc g_variant_n_children(value: ptr GVariant): csize_t
proc g_variant_get_child_value(value: ptr GVariant, index: csize_t): ptr GVariant
proc g_variant_get_variant(value: ptr GVariant): ptr GVariant
proc g_variant_unref(value: ptr GVariant)
{.pop.}
proc g_unix_signal_add(signum: cint, callback: SourceFn, data: pointer): cuint
  {.importc, header: "<glib-unix.h>".}

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <gio/gio.h>
#include <glib-unix.h>
/* GDBusSignalCallback uses const gchar * for its borrowed strings, while
 * Nim cstring is char *. GCC 14+ rejects that incompatible callback type.
 * Let the actual GIO header own the callback ABI. Pass only the fixed
 * subscription kind and borrowed variant into Nim; no string casts, heap
 * allocation, or function-pointer casts are needed. All callbacks belong
 * to this reader's one main context. */
typedef void (*WaybarEventsSignalFn)(gint, GVariant *);
static WaybarEventsSignalFn signal_callback;
static void waybar_events_signal_dispatch(GDBusConnection *connection,
        const gchar *sender, const gchar *path, const gchar *iface,
        const gchar *member, GVariant *parameters, gpointer data) {
    (void)connection;
    (void)sender;
    (void)path;
    (void)iface;
    (void)member;
    signal_callback(GPOINTER_TO_INT(data), parameters);
}
static guint waybar_events_subscribe(GDBusConnection *connection,
        const gchar *sender, const gchar *iface, const gchar *member,
        const gchar *path, const gchar *arg0, gint kind,
        WaybarEventsSignalFn callback) {
    if (!callback || (signal_callback && signal_callback != callback)) return 0;
    signal_callback = callback;
    return g_dbus_connection_signal_subscribe(connection, sender, iface,
        member, path, arg0, G_DBUS_SIGNAL_FLAGS_NONE,
        waybar_events_signal_dispatch, GINT_TO_POINTER(kind), NULL);
}
/* Keep the GObject signal ABI in C, including the documented G_CALLBACK
 * conversion. Nim never needs to invent a generic function pointer type. */
typedef void (*WaybarEventsClosedFn)(GDBusConnection *, gboolean, GError *, gpointer);
static gulong waybar_events_watch_closed(GDBusConnection *connection,
        WaybarEventsClosedFn callback) {
    return g_signal_connect(connection, "closed", G_CALLBACK(callback), NULL);
}
/* GVariant strings remain borrowed and const-qualified across the ABI. */
static const char *waybar_events_variant_signature(GVariant *value) {
    return g_variant_get_type_string(value);
}
static const char *waybar_events_variant_string(GVariant *value, gsize *length) {
    return g_variant_get_string(value, length);
}
/* The header owns GIOCondition's ABI; never cast an incompatible function
 * pointer. One reader owns this source for its complete process lifetime. */
static GSourceFunc consumer_callback;
static gboolean waybar_consumer_closed(gint fd, GIOCondition condition, gpointer data) {
    (void)fd;
    (void)condition;
    return consumer_callback(data);
}
static guint waybar_events_watch_consumer(GSourceFunc callback, gpointer data) {
    consumer_callback = callback;
    return g_unix_fd_add(STDOUT_FILENO, G_IO_ERR | G_IO_HUP | G_IO_NVAL,
                         waybar_consumer_closed, data);
}
/* An absent or blocked Waybar consumer terminates this read-only listener.
 * No GLib callback can be held indefinitely by stdout backpressure. */
static int waybar_events_write(const char *data, size_t length) {
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK)) return -1;
    ssize_t n;
    do { n = write(STDOUT_FILENO, data, length); } while (n < 0 && errno == EINTR);
    (void)fcntl(STDOUT_FILENO, F_SETFL, flags);
    return n == (ssize_t)length ? 0 : -1;
}
static void waybar_events_ignore_pipe(void) { signal(SIGPIPE, SIG_IGN); }
""".}
proc watchClosed(connection: ptr GDBusConnection, callback: ClosedFn): culong
  {.importc: "waybar_events_watch_closed", nodecl.}
proc variantSignature(value: ptr GVariant): VariantText
  {.importc: "waybar_events_variant_signature", nodecl.}
proc variantString(value: ptr GVariant, length: ptr csize_t): VariantText
  {.importc: "waybar_events_variant_string", nodecl.}
proc publish(data: cstring, length: csize_t): cint
  {.importc: "waybar_events_write", nodecl.}
proc ignorePipe() {.importc: "waybar_events_ignore_pipe", nodecl.}
proc watchConsumer(callback: SourceFn, data: pointer): cuint
  {.importc: "waybar_events_watch_consumer", nodecl.}
proc subscribeSignal(connection: ptr GDBusConnection,
    sender, iface, member, path, arg0: cstring, eventKind: cint,
    callback: SignalFn): cuint
  {.importc: "waybar_events_subscribe", nodecl.}

when not defined(waybarEventsContractTest):
  const
    systemd = "org.freedesktop.systemd1"
    notifications = "org.freedesktop.Notifications"

const
  properties = "org.freedesktop.DBus.Properties"
  manager = "org.freedesktop.systemd1.Manager"
  mako = "fr.emersion.Mako"
  makoPath = "/fr/emersion/Mako"
  managerPath = "/org/freedesktop/systemd1"
  busDaemon = "org.freedesktop.DBus"
  busPath = "/org/freedesktop/DBus"
  unitInterface = "org.freedesktop.systemd1.Unit"
  ownerEvent = 1.cint
  unitEvent = 2.cint
  propertyEvent = 3.cint
  states = ["active", "activating", "reloading", "deactivating", "inactive",
            "failed", "maintenance", "refreshing"]

var
  mode, destination, unit, unitPath, last: string
  loop: ptr GMainLoop
  connection: ptr GDBusConnection
  connectionCancel, pending: ptr GCancellable
  closedHandler: culong
  subscriptions, sources: seq[cuint]
  scheduled: cuint
  generation, requestGeneration: uint64
  alive = true
  dirty, subscribed, subscribing: bool
  outcome: int

proc stop(code: int) =
  if not alive: return
  alive = false
  outcome = code
  if connectionCancel != nil: g_cancellable_cancel(connectionCancel)
  if pending != nil: g_cancellable_cancel(pending)
  if loop != nil: g_main_loop_quit(loop)

proc emit(state = "unavailable") =
  if not alive: return
  let rendered = renderedStatus(mode, state) & "\n"
  if rendered != last:
    if publish(rendered.cstring, csize_t(rendered.len)) != 0:
      stop(0)
    else:
      last = rendered

proc queue()
proc refresh(data: pointer): cint {.cdecl, raises: [].}

proc queue() =
  if not alive: return
  dirty = true
  if connection != nil and pending == nil and scheduled == 0:
    # Preserve the first deadline across a burst; at most 10 requests/sec.
    scheduled = g_timeout_add(100, refresh, nil)
    if scheduled == 0: stop(1)

proc compareText(value: VariantText; expected: cstring): cint
  {.importc: "strcmp", cdecl, header: "<string.h>".}
proc copyText(destination: pointer; source: VariantText; length: csize_t): pointer
  {.importc: "memcpy", cdecl, header: "<string.h>".}

proc sameText(value: VariantText; expected: cstring): bool {.inline.} =
  cast[pointer](value)!=nil and compareText(value,expected)==0

proc variantType(value: ptr GVariant, expected: string): bool =
  value != nil and sameText(variantSignature(value),expected.cstring)

proc boundedString(value: ptr GVariant, limit: int): string =
  if limit<0 or not variantType(value, "s"): return ""
  var size: csize_t
  let data = variantString(value, addr size)
  if cast[pointer](data)==nil or size > csize_t(limit): return ""
  result=newString(int(size))
  if size>0: discard copyText(addr result[0],data,size)

proc readReply(reply: ptr GVariant): string =
  if reply == nil or g_variant_get_size(reply) > 16384: return "unavailable"
  if mode == "notifications":
    if not variantType(reply, "(as)"): return "unavailable"
    let modes = g_variant_get_child_value(reply, 0)
    defer: g_variant_unref(modes)
    let count = g_variant_n_children(modes)
    if count > 64: return "unavailable"
    var dnd = false
    for i in 0..<int(count):
      let item = g_variant_get_child_value(modes, csize_t(i))
      var size: csize_t
      let value = variantString(item, addr size)
      let valid = cast[pointer](value)!=nil and size <= 128
      if valid and sameText(value,"do-not-disturb"): dnd = true
      g_variant_unref(item)
      if not valid: return "unavailable"
    return (if dnd: "dnd" else: "normal")
  if not variantType(reply, "(v)"): return "unavailable"
  let wrapper = g_variant_get_child_value(reply, 0)
  defer: g_variant_unref(wrapper)
  let state = g_variant_get_variant(wrapper)
  defer: g_variant_unref(state)
  let value = boundedString(state, 32)
  if value in states: value else: "unavailable"

proc completed(source: ptr GObject, res: ptr GAsyncResult, data: pointer) {.cdecl, raises: [].} =
  var error: ptr GError
  let reply = g_dbus_connection_call_finish(cast[ptr GDBusConnection](source), res, addr error)
  if pending != nil:
    g_object_unref(pending)
    pending = nil
  defer:
    if reply != nil: g_variant_unref(reply)
    if error != nil: g_error_free(error)
  try:
    if alive and requestGeneration == generation:
      if reply != nil:
        if subscribing and variantType(reply, "()"):
          subscribed = true
          dirty = true
        elif not subscribing:
          emit(readReply(reply))
        else:
          emit()
      elif error != nil:
        let remote = g_dbus_error_get_remote_error(error)
        let name = if remote == nil: "" else: $remote
        if remote != nil: g_free(cast[pointer](remote))
        if subscribing and name == "org.freedesktop.systemd1.AlreadySubscribed":
          subscribed = true
          dirty = true
        elif mode != "notifications" and not subscribing and
             name in ["org.freedesktop.DBus.Error.UnknownObject", "org.freedesktop.systemd1.NoSuchUnit"]:
          emit("inactive")
        else:
          emit()
      else:
        emit()
    if dirty and alive: queue()
  except CatchableError:
    stop(1)

proc refresh(data: pointer): cint {.cdecl, raises: [].} =
  scheduled = 0
  if not alive or pending != nil: return 0
  try:
    dirty = false
    requestGeneration = generation
    subscribing = mode != "notifications" and not subscribed
    var path, iface, member, signature: string
    var arguments: ptr GVariant
    if subscribing:
      (path, iface, member, signature) = (managerPath, manager, "Subscribe", "()")
    elif mode == "notifications":
      (path, iface, member, signature) = (makoPath, mako, "ListModes", "(as)")
    else:
      (path, iface, member, signature) = (unitPath, properties, "Get", "(v)")
      arguments = g_variant_new("(ss)", unitInterface.cstring, "ActiveState".cstring)
    let replyType = g_variant_type_new(signature.cstring)
    defer: g_variant_type_free(replyType)
    pending = g_cancellable_new()
    # G_DBUS_CALL_FLAGS_NO_AUTO_START: never launch a missing status provider.
    g_dbus_connection_call(connection, destination.cstring, path.cstring, iface.cstring,
      member.cstring, arguments, replyType, 1, 4000, pending, completed, nil)
  except CatchableError:
    stop(1)
  return 0

proc propertiesChanged(parameters: ptr GVariant): bool =
  if not variantType(parameters, "(sa{sv}as)") or g_variant_get_size(parameters) > 65536:
    return false
  let changed = g_variant_get_child_value(parameters, 1)
  let invalidated = g_variant_get_child_value(parameters, 2)
  defer:
    g_variant_unref(changed)
    g_variant_unref(invalidated)
  let count = g_variant_n_children(changed)
  let invalidCount = g_variant_n_children(invalidated)
  if count > 256 or invalidCount > 256: return false
  let wanted = if mode == "notifications": "Modes" else: "ActiveState"
  for i in 0..<int(count):
    let entry = g_variant_get_child_value(changed, csize_t(i))
    let key = g_variant_get_child_value(entry, 0)
    let matched = boundedString(key, 128) == wanted
    g_variant_unref(key)
    g_variant_unref(entry)
    if matched: return true
  for i in 0..<int(invalidCount):
    let key = g_variant_get_child_value(invalidated, csize_t(i))
    let matched = boundedString(key, 128) == wanted
    g_variant_unref(key)
    if matched: return true
  return false

proc changed(eventKind: cint, parameters: ptr GVariant) {.cdecl, raises: [].} =
  if not alive: return
  try:
    case eventKind
    of ownerEvent:
      if not variantType(parameters, "(sss)") or g_variant_get_size(parameters) > 4096: return
      inc generation
      if pending != nil: g_cancellable_cancel(pending)
      subscribed = mode == "notifications"
      emit()
      queue()
    of unitEvent:
      if not variantType(parameters, "(so)") or g_variant_get_size(parameters) > 4096: return
      inc generation
      queue()
    of propertyEvent:
      if propertiesChanged(parameters):
        inc generation
        queue()
    else: discard
  except CatchableError:
    stop(1)

proc listen(sender, iface, member, path, arg0: string, eventKind: cint) =
  let id = subscribeSignal(connection, sender.cstring, iface.cstring,
    member.cstring, path.cstring, arg0.cstring, eventKind, changed)
  if id == 0:
    raise newException(IOError, "GIO signal subscription failed")
  subscriptions.add(id)

proc connectionClosed(conn: ptr GDBusConnection, vanished: cint, error: ptr GError,
                      data: pointer) {.cdecl, raises: [].} =
  try:
    emit()
    stop(1)
  except CatchableError:
    stop(1)

proc connected(source: ptr GObject, res: ptr GAsyncResult, data: pointer) {.cdecl, raises: [].} =
  var error: ptr GError
  let candidate = g_bus_get_finish(res, addr error)
  if error != nil: g_error_free(error)
  if not alive:
    if candidate != nil: g_object_unref(candidate)
    return
  if candidate == nil:
    stop(1)
    return
  try:
    connection = candidate
    g_dbus_connection_set_exit_on_close(connection, 0)
    closedHandler = watchClosed(connection, connectionClosed)
    if closedHandler == 0:
      raise newException(IOError, "GIO closed signal subscription failed")
    listen(busDaemon, busDaemon, "NameOwnerChanged", busPath, destination, ownerEvent)
    listen(destination, properties, "PropertiesChanged",
      (if mode == "notifications": makoPath else: unitPath),
      (if mode == "notifications": mako else: unitInterface), propertyEvent)
    if mode != "notifications":
      listen(destination, manager, "UnitNew", managerPath, unit, unitEvent)
      listen(destination, manager, "UnitRemoved", managerPath, unit, unitEvent)
    queue()
  except CatchableError:
    stop(1)

proc connectionDeadline(data: pointer): cint {.cdecl, raises: [].} =
  if connection == nil: stop(1)
  return 0

proc reconcile(data: pointer): cint {.cdecl, raises: [].} =
  try: queue()
  except CatchableError: stop(1)
  return (if alive: 1.cint else: 0.cint)

proc shutdown(data: pointer): cint {.cdecl, raises: [].} =
  stop(0)
  return 0

proc removeSource(id: cuint) =
  if id != 0 and g_main_context_find_source_by_id(g_main_context_default(), id) != nil:
    discard g_source_remove(id)

proc runReader(connectBus = true): int =
  ignorePipe()
  loop = g_main_loop_new(nil, 0)
  connectionCancel = g_cancellable_new()
  defer:
    removeSource(scheduled)
    for id in sources: removeSource(id)
    if pending != nil:
      g_cancellable_cancel(pending)
      g_object_unref(pending)
    g_cancellable_cancel(connectionCancel)
    g_object_unref(connectionCancel)
    if connection != nil:
      for id in subscriptions: g_dbus_connection_signal_unsubscribe(connection, id)
      if closedHandler != 0: g_signal_handler_disconnect(connection, closedHandler)
      g_object_unref(connection)
    g_main_loop_unref(loop)
  # No writable interest: an idle, healthy consumer causes no wakeups.
  let consumerSource = watchConsumer(shutdown, nil)
  if consumerSource == 0: return 1
  sources.add(consumerSource)
  emit()
  if not alive: return outcome
  for number in [SIGINT, SIGTERM, SIGHUP]:
    sources.add(g_unix_signal_add(number, shutdown, nil))
  if connectBus:
    sources.add(g_timeout_add_seconds(5, connectionDeadline, nil))
    sources.add(g_timeout_add_seconds(60, reconcile, nil))
    # G_BUS_TYPE_SESSION = 2. The validated pathname address is set below.
    g_bus_get(2, connectionCancel, connected, nil)
  g_main_loop_run(loop)
  return outcome

proc main(): int =
  when defined(waybarEventsContractTest):
    # Synthetic consumer lifecycle: no session bus or status provider.
    if paramCount() == 2 and paramStr(1) == "--watch-fixture" and
        paramStr(2) in ["notifications", "capture", "wayscriber"]:
      mode = paramStr(2)
      return runReader(false)
    if paramCount() != 2 or paramStr(1) notin ["notifications", "capture", "wayscriber"]: return 2
    echo renderedStatus(paramStr(1), paramStr(2))
    return 0
  else:
    if paramCount() != 1 or paramStr(1) notin ["notifications", "capture", "wayscriber"]: return 2
    mode = paramStr(1)
    let uid = getuid()
    if uid == 0 or geteuid() != uid: return 2
    let runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
    let bus = runtime & "/bus"
    var dirInfo, busInfo: Stat
    if lstat(runtime.cstring, dirInfo) != 0 or lstat(bus.cstring, busInfo) != 0 or
       not S_ISDIR(dirInfo.st_mode) or dirInfo.st_uid != uid or
       (dirInfo.st_mode and Mode(0o7777)) != Mode(0o700) or
       not S_ISSOCK(busInfo.st_mode) or busInfo.st_uid != uid or busInfo.st_nlink != 1:
      return 1
    putEnv("DBUS_SESSION_BUS_ADDRESS", "unix:path=" & bus)
    destination = if mode == "notifications": notifications else: systemd
    unit = if mode == "wayscriber": "wayscriber.service" else: "labwc-screen-recording.service"
    unitPath = if mode == "wayscriber": managerPath & "/unit/wayscriber_2eservice"
               else: managerPath & "/unit/labwc_2dscreen_2drecording_2eservice"
    subscribed = mode == "notifications"
    return runReader()

when isMainModule:
  var resultCode = 1
  try: resultCode = main()
  except CatchableError: discard
  when not defined(waybarEventsContractTest):
    if resultCode != 0:
      stderr.writeLine("waybar_status outcome=unavailable cause=native_reader")
      if paramCount() == 1 and paramStr(1) == "notifications":
        # Preserve the error bell/menu until Waybar's bounded restart interval.
        ignorePipe()
        let message = renderedStatus("notifications", "unavailable") & "\n"
        discard publish(message.cstring, csize_t(message.len))
        resultCode = 0
  quit(resultCode)
