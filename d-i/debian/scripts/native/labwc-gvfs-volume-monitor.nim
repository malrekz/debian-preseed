# Native GVfs remote monitor. GLib owns transport, variant and subprocess
# mechanics; the desktop worker alone owns ordered sync/unmount/power-off.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native GVfs monitor target".}
import std/[os, posix, sets, strutils, tables]

type
  ConstCString {.importc: "const char*".} = cstring
  BorrowedGText = distinct ConstCString
  GObject {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GAsyncResult {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GDBusConnection {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GDBusMethodInvocation {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GDBusNodeInfo {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GCancellable {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GSubprocess {.importc, header:"<gio/gio.h>", incompleteStruct.} = object
  GVariant {.importc, header:"<glib.h>", incompleteStruct.} = object
  GVariantType {.importc, header:"<glib.h>", incompleteStruct.} = object
  GError {.importc, header:"<glib.h>", incompleteStruct.} = object
  GMainLoop {.importc, header:"<glib.h>", incompleteStruct.} = object
  AsyncFn = proc(source: ptr GObject; res: ptr GAsyncResult; data: pointer) {.cdecl, raises: [].}
  SourceFn = proc(data: pointer): cint {.cdecl, raises: [].}
  MethodFn = proc(sender, member: BorrowedGText; parameters: ptr GVariant;
                  invocation: ptr GDBusMethodInvocation) {.cdecl, raises: [].}
  SignalFn = proc(connection: ptr GDBusConnection; member: BorrowedGText; parameters: ptr GVariant) {.cdecl, raises: [].}
  ClosedFn = proc(connection: ptr GDBusConnection; remote: cint; error: ptr GError; data: pointer) {.cdecl, raises: [].}

{.push importc, header:"<gio/gio.h>".}
proc g_main_loop_new(context: pointer; running: cint): ptr GMainLoop
proc g_main_loop_run(loop: ptr GMainLoop)
proc g_main_loop_quit(loop: ptr GMainLoop)
proc g_main_loop_unref(loop: ptr GMainLoop)
proc g_source_remove(id: cuint): cint
proc g_object_unref(obj: pointer)
proc g_error_free(error: ptr GError)
proc g_cancellable_new(): ptr GCancellable
proc g_cancellable_cancel(cancel: ptr GCancellable)
proc g_cancellable_is_cancelled(cancel: ptr GCancellable): cint
proc g_dbus_connection_set_exit_on_close(connection: ptr GDBusConnection; enabled: cint)
proc g_dbus_connection_is_closed(connection: ptr GDBusConnection): cint
proc g_dbus_connection_close(connection: ptr GDBusConnection; cancel: ptr GCancellable; cb: AsyncFn; data: pointer)
proc g_dbus_connection_close_sync(connection: ptr GDBusConnection; cancel: ptr GCancellable; error: ptr ptr GError): cint
proc g_dbus_connection_unregister_object(connection: ptr GDBusConnection; id: cuint): cint
proc g_dbus_connection_signal_unsubscribe(connection: ptr GDBusConnection; id: cuint)
proc g_dbus_connection_call(connection: ptr GDBusConnection; destination,path,iface,member: cstring;
    parameters: ptr GVariant; replyType: ptr GVariantType; flags,timeout: cint;
    cancel: ptr GCancellable; callback: AsyncFn; data: pointer)
proc g_dbus_connection_call_sync(connection: ptr GDBusConnection; destination,path,iface,member: cstring;
    parameters: ptr GVariant; replyType: ptr GVariantType; flags,timeout: cint;
    cancel: ptr GCancellable; error: ptr ptr GError): ptr GVariant
proc g_dbus_connection_call_finish(connection: ptr GDBusConnection; res: ptr GAsyncResult; error: ptr ptr GError): ptr GVariant
proc g_dbus_connection_emit_signal(connection: ptr GDBusConnection; destination,path,iface,member: cstring;
    parameters: ptr GVariant; error: ptr ptr GError): cint
proc g_dbus_method_invocation_return_value(invocation: ptr GDBusMethodInvocation; value: ptr GVariant)
proc g_dbus_method_invocation_return_gerror(invocation: ptr GDBusMethodInvocation; error: ptr GError)
proc g_dbus_node_info_new_for_xml(xml: cstring; error: ptr ptr GError): ptr GDBusNodeInfo
proc g_dbus_node_info_unref(info: ptr GDBusNodeInfo)
proc g_dbus_is_unique_name(name: BorrowedGText): cint
proc g_variant_type_new(signature: cstring): ptr GVariantType
proc g_variant_type_free(kind: ptr GVariantType)
proc g_variant_new(signature: cstring): ptr GVariant {.varargs.}
proc g_variant_new_string(value: cstring): ptr GVariant
proc g_variant_new_tuple(children: ptr ptr GVariant; count: csize_t): ptr GVariant
proc g_variant_ref_sink(value: ptr GVariant): ptr GVariant
proc g_variant_get_size(value: ptr GVariant): csize_t
proc g_variant_n_children(value: ptr GVariant): csize_t
proc g_variant_get_child_value(value: ptr GVariant; index: csize_t): ptr GVariant
proc g_variant_lookup_value(value: ptr GVariant; key: cstring; kind: ptr GVariantType): ptr GVariant
proc g_variant_get_boolean(value: ptr GVariant): cint
proc g_variant_get_uint32(value: ptr GVariant): uint32
proc g_variant_unref(value: ptr GVariant)
proc g_subprocess_wait_async(process: ptr GSubprocess; cancel: ptr GCancellable; cb: AsyncFn; data: pointer)
proc g_subprocess_wait_finish(process: ptr GSubprocess; res: ptr GAsyncResult; error: ptr ptr GError): cint
proc g_subprocess_get_successful(process: ptr GSubprocess): cint
{.pop.}
proc g_unix_signal_add(signum: cint; callback: SourceFn; data: pointer): cuint
  {.importc, header:"<glib-unix.h>".}

{.emit: """
#include <gio/gio.h>
#include <glib-unix.h>
typedef void (*VolumeMethod)(const char *,const char *,GVariant *,GDBusMethodInvocation *);
typedef void (*VolumeSignal)(GDBusConnection *,const char *,GVariant *);
static VolumeMethod volume_method;
static VolumeSignal volume_signal;
static void volume_method_bridge(GDBusConnection *c,const gchar *sender,
        const gchar *path,const gchar *iface,const gchar *member,
        GVariant *params,GDBusMethodInvocation *inv,gpointer data) {
    (void)c;(void)path;(void)iface;(void)data;
    volume_method(sender,member,params,inv);
}
static void volume_signal_bridge(GDBusConnection *c,const gchar *sender,
        const gchar *path,const gchar *iface,const gchar *member,
        GVariant *params,gpointer data) {
    (void)sender;(void)path;(void)iface;(void)data;
    volume_signal(c,member,params);
}
static guint volume_register(GDBusConnection *c,const char *path,GDBusNodeInfo *info,
        VolumeMethod cb,GError **error) {
    static const GDBusInterfaceVTable vtable={.method_call=volume_method_bridge};
    volume_method=cb;
    return g_dbus_connection_register_object(c,path,info->interfaces[0],&vtable,NULL,NULL,error);
}
static guint volume_subscribe(GDBusConnection *c,const char *sender,const char *path,
        const char *iface,const char *member,VolumeSignal cb) {
    volume_signal=cb;
    return g_dbus_connection_signal_subscribe(c,sender,iface,member,path,NULL,
        G_DBUS_SIGNAL_FLAGS_NONE,volume_signal_bridge,NULL,NULL);
}
static GDBusConnection *volume_connect(const char *address,GError **error) {
    return g_dbus_connection_new_for_address_sync(address,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT|G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
        NULL,NULL,error);
}
static const char *volume_string(GVariant *value,gsize *length) {
    return g_variant_get_string(value,length);
}
static const char *volume_type(GVariant *value) {
    return g_variant_get_type_string(value);
}
/* Keep the const gchar ** end-pointer ABI on the C side. Nim's cstring
 * maps to char *, including when a typed NULL is emitted for ptr cstring.
 * The fixture parser requires a complete input, not a parsed prefix. */
static GVariant *volume_parse_complete(const GVariantType *kind,
        const gchar *input,GError **error) {
    return g_variant_parse(kind,input,NULL,NULL,error);
}
static int volume_mounted(GError *error) {
    if (!error) return 0;
    if (g_error_matches(error,G_IO_ERROR,G_IO_ERROR_ALREADY_MOUNTED)) return 1;
    gchar *remote=g_dbus_error_get_remote_error(error);
    int matched=g_strcmp0(remote,"org.freedesktop.UDisks2.Error.AlreadyMounted")==0;
    g_free(remote);return matched;
}
static void volume_failure(GDBusMethodInvocation *inv,int kind,const char *message) {
    const GIOErrorEnum codes[]={G_IO_ERROR_FAILED,G_IO_ERROR_INVALID_ARGUMENT,
        G_IO_ERROR_CLOSED,G_IO_ERROR_BUSY,G_IO_ERROR_NO_SPACE,G_IO_ERROR_CANCELLED,G_IO_ERROR_NOT_FOUND};
    g_dbus_method_invocation_return_error_literal(inv,G_IO_ERROR,codes[kind],message);
}
static GSubprocess *volume_spawn(char **argv,char **environment,GError **error) {
    GSubprocessLauncher *launcher=g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDOUT_SILENCE);
    g_subprocess_launcher_set_cwd(launcher,"/");
    g_subprocess_launcher_set_environ(launcher,environment);
    GSubprocess *process=g_subprocess_launcher_spawnv(launcher,(const gchar *const *)argv,error);
    g_object_unref(launcher);return process;
}
""".}
proc register(c: ptr GDBusConnection; path: cstring; info: ptr GDBusNodeInfo; cb: MethodFn; err: ptr ptr GError): cuint {.importc:"volume_register",nodecl.}
proc subscribe(c: ptr GDBusConnection; sender,path,iface,member: cstring; cb: SignalFn): cuint {.importc:"volume_subscribe",nodecl.}
proc connectRaw(address: cstring; err: ptr ptr GError): ptr GDBusConnection {.importc:"volume_connect",nodecl.}
proc variantString(value: ptr GVariant; length: ptr csize_t): BorrowedGText {.importc:"volume_string",nodecl.}
proc variantType(value: ptr GVariant): BorrowedGText {.importc:"volume_type",nodecl.}
proc parseComplete(kind: ptr GVariantType; input: cstring; error: ptr ptr GError): ptr GVariant {.importc:"volume_parse_complete",nodecl.}
proc alreadyMounted(error: ptr GError): cint {.importc:"volume_mounted",nodecl.}
proc failure(inv: ptr GDBusMethodInvocation; kind: cint; message: cstring) {.importc:"volume_failure",nodecl.}
proc spawn(argv,environment: cstringArray; err: ptr ptr GError): ptr GSubprocess {.importc:"volume_spawn",nodecl.}

const
  name = "org.gtk.vfs.LabwcVolumeMonitor"
  upstream = "org.gtk.vfs.UDisks2VolumeMonitor"
  path = "/org/gtk/Private/RemoteVolumeMonitor"
  iface = "org.gtk.Private.RemoteVolumeMonitor"
  dbus = "org.freedesktop.DBus"
  dbusPath = "/org/freedesktop/DBus"
  worker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-external-drives"
  runtimeBase = "__INSTALLER_PATH_DIR_RUN_USER__"
  devicePrefix = "__INSTALLER_PATH_DIR_DEV__/"
  drive = "(ssssbbbbbbbbuasa{ss}sa{sv})"
  volume = "(ssssssbbssa{ss}sa{sv})"
  mount = "(ssssssbsassa{sv})"
  listSignature = "(a" & drive & "a" & volume & "a" & mount & ")"
  methods = [
    ("IsSupported","","b"),("List","","a" & drive & "a" & volume & "a" & mount),
    ("CancelOperation","s","b"),("MountUnmount","ssus",""),("VolumeMount","ssus",""),
    ("DriveEject","ssus",""),("DrivePollForMedia","ss",""),("DriveStart","ssus",""),
    ("DriveStop","ssus",""),("MountOpReply","sisssiib",""),("MountOpReply2","sisssiiba{sv}","")]
  signals = [
    ("DriveChanged","ss" & drive),("DriveConnected","ss" & drive),("DriveDisconnected","ss" & drive),
    ("DriveEjectButton","ss" & drive),("DriveStopButton","ss" & drive),
    ("VolumeChanged","ss" & volume),("VolumeAdded","ss" & volume),("VolumeRemoved","ss" & volume),
    ("MountChanged","ss" & mount),("MountAdded","ss" & mount),("MountPreUnmount","ss" & mount),("MountRemoved","ss" & mount),
    ("MountOpAskPassword","sssssu"),("MountOpAskQuestion","sssas"),
    ("MountOpShowProcesses","sssaias"),("MountOpShowUnmountProgress","sssxx"),("MountOpAborted","ss")]
  removals = ["MountUnmount","DriveEject","DriveStop"]
  maxBytes = 2*1024*1024
  maxRecords = 128
  maxClients = 32
  maxPending = 64
  controlTimeout = 5000
  operationTimeout = 1800000

type
  Phase = enum forwarded, reconcile, inventory, working
  Request {.acyclic.} = ref object
    phase: Phase
    inv: ptr GDBusMethodInvocation
    cancel: ptr GCancellable
    original: ptr GError
    process: ptr GSubprocess
    sender, member, identifier, cancelId, dialog: string
  Client = object
    connection: ptr GDBusConnection
    subscription: cuint

var
  loop: ptr GMainLoop
  mainConnection: ptr GDBusConnection
  clients = initTable[string,Client]()
  listeners = initHashSet[string]()
  requests = initTable[uint,Request]()
  serial, removalId: uint
  stopping, failed: bool
  address, runtime: string

proc invalid() {.noreturn.} = raise newException(ValueError,"invalid volume-monitor state")
proc logEvent(message: string) =
  # Diagnostics must not invalidate ownership of an asynchronous operation.
  try: stderr.writeLine(message)
  except CatchableError: discard
proc unref(value: ptr GVariant) =
  if value != nil: g_variant_unref(value)
proc freeError(error: ptr GError) =
  if error != nil: g_error_free(error)
proc compareText(value: BorrowedGText; expected: cstring): cint
  {.importc: "strcmp", cdecl, header: "<string.h>".}
proc textLength(value: BorrowedGText; capacity: csize_t): csize_t
  {.importc: "strnlen", cdecl, header: "<string.h>".}
proc copyTextRaw(destination: pointer; source: BorrowedGText; length: csize_t): pointer
  {.importc: "memcpy", cdecl, header: "<string.h>".}

proc sameType(value: ptr GVariant; expected: string): bool =
  if value==nil: return false
  let signature=variantType(value)
  cast[pointer](signature)!=nil and compareText(signature,expected.cstring)==0

proc copyText(value: BorrowedGText; length: csize_t): string =
  if cast[pointer](value)==nil or length>csize_t(maxBytes): invalid()
  result=newString(int(length))
  if length>0: discard copyTextRaw(addr result[0],value,length)

proc callbackText(value: BorrowedGText): string =
  if cast[pointer](value)==nil: invalid()
  let length=textLength(value,256)
  if length>255: invalid()
  copyText(value,length)

proc text(value: ptr GVariant): string =
  if not sameType(value,"s"): invalid()
  var length:csize_t
  let data=variantString(value,addr length)
  copyText(data,length)
proc field(value: ptr GVariant; index: int): string =
  let child = g_variant_get_child_value(value,csize_t(index))
  defer: unref(child)
  text(child)
proc unsignedField(value: ptr GVariant; index: int): uint32 =
  let child = g_variant_get_child_value(value,csize_t(index))
  defer: unref(child)
  g_variant_get_uint32(child)
proc boolField(value: ptr GVariant): bool =
  let child = g_variant_get_child_value(value,0)
  defer: unref(child)
  g_variant_get_boolean(child) != 0

proc nextType(signature: string; offset: var int) =
  while signature[offset] == 'a': inc offset
  if signature[offset] in {'(','{'}:
    let closing = if signature[offset] == '(': ')' else: '}'
    inc offset
    while signature[offset] != closing: nextType(signature,offset)
    inc offset
  else: inc offset

proc xmlArgs(signature,direction: string): string =
  var offset=0
  while offset < signature.len:
    let start=offset
    nextType(signature,offset)
    result.add("<arg type=\"" & signature[start..<offset] & "\"")
    if direction.len > 0: result.add(" direction=\"" & direction & "\"")
    result.add("/>")

proc xml(): string =
  result="<node><interface name=\"" & iface & "\">"
  for spec in methods:
    result.add("<method name=\"" & spec[0] & "\">" & xmlArgs(spec[1],"in") &
      xmlArgs(spec[2],"out") & "</method>")
  for spec in signals:
    result.add("<signal name=\"" & spec[0] & "\">" & xmlArgs(spec[1],"") & "</signal>")
  result.add("</interface></node>")

proc validInventory(value: ptr GVariant): bool =
  result = false
  if not sameType(value,listSignature) or g_variant_get_size(value)>maxBytes: return false
  for i in 0..<3:
    let records=g_variant_get_child_value(value,csize_t(i))
    let count=g_variant_n_children(records)
    unref(records)
    if count>maxRecords: return false
  result = true

proc uniqueRecord(value: ptr GVariant; kind: int; identifier: string): ptr GVariant =
  let records=g_variant_get_child_value(value,csize_t(kind))
  defer: unref(records)
  try:
    for i in 0..<int(g_variant_n_children(records)):
      var row=g_variant_get_child_value(records,csize_t(i))
      try:
        if field(row,0)==identifier:
          if result!=nil:
            unref(result)
            result=nil
            return
          result=row
          row=nil # transfer exactly one owned reference
      finally:
        unref(row)
  except CatchableError:
    unref(result)
    result=nil
    raise

proc mountedPair(identifier: string; value: ptr GVariant): tuple[vol, mnt: ptr GVariant] =
  if not validInventory(value): return
  var v=uniqueRecord(value,1,identifier)
  defer: unref(v)
  if v==nil: return
  let mountId=field(v,9)
  if mountId.len==0: return
  var m=uniqueRecord(value,2,mountId)
  defer: unref(m)
  if m==nil or field(m,7)!=identifier or not field(m,5).startsWith("file:///"): return
  # The caller owns both references. Never accept a guessed device, UUID or
  # mount path when the exact bidirectional upstream identity is absent.
  result=(v,m)
  v=nil
  m=nil

proc emitTo(destination,member: string; body: ptr GVariant): bool =
  var error: ptr GError
  result=g_dbus_connection_emit_signal(mainConnection,destination.cstring,path,iface,
    member.cstring,body,addr error)!=0
  freeError(error)
  if not result: logEvent("volume-monitor event=signal-delivery-failed member=" & member)

proc emitRecord(destination,member: string; record: ptr GVariant): bool =
  var children = [g_variant_ref_sink(g_variant_new_string(name.cstring)),
    g_variant_ref_sink(g_variant_new_string(field(record,0).cstring)),record]
  defer: unref(children[0]); unref(children[1])
  let body=g_variant_ref_sink(g_variant_new_tuple(addr children[0],csize_t(children.len)))
  defer: unref(body)
  emitTo(destination,member,body)

proc reconcileMounted(destination,identifier: string; value: ptr GVariant): bool =
  let pair=mountedPair(identifier,value)
  if pair.vol==nil: return false
  try:
    # Preserve the ordered signal delivery on this same bus connection.
    if not emitRecord(destination,"MountAdded",pair.mnt): return false
    return emitRecord(destination,"VolumeChanged",pair.vol)
  finally:
    unref(pair.vol)
    unref(pair.mnt)

proc validDevice(device: string): bool =
  if not device.startsWith(devicePrefix): return false
  let first=devicePrefix.len
  let length=device.len-first
  if length notin 1..128: return false
  if device[first]=='.' and (length==1 or (length==2 and device[first+1]=='.')):
    return false
  for i in first..<device.len:
    if device[i] notin {'a'..'z','A'..'Z','0'..'9','.','_','+','-'}: return false
  return true

proc removalCommand(member,identifier: string; value: ptr GVariant): seq[string] =
  if not validInventory(value): invalid()
  var record: ptr GVariant
  var index: int
  var operation: string
  if member=="MountUnmount":
    let m=uniqueRecord(value,2,identifier)
    if m==nil: invalid()
    defer: unref(m)
    record=uniqueRecord(value,1,field(m,7))
    index=10
    operation="--unmount-device"
  elif member in ["DriveStop","DriveEject"]:
    record=uniqueRecord(value,0,identifier)
    index=14
    operation="--power-off-device"
  else: invalid()
  if record==nil: invalid()
  defer: unref(record)
  if member=="MountUnmount" and field(record,9)!=identifier: invalid()
  let properties=g_variant_get_child_value(record,csize_t(index))
  defer: unref(properties)
  let dev=g_variant_lookup_value(properties,"unix-device",nil)
  if dev==nil: invalid()
  defer: unref(dev)
  let device=text(dev)
  if not validDevice(device): invalid()
  @[worker,operation,device]

proc openConnection(): ptr GDBusConnection =
  var error: ptr GError
  result=connectRaw(address.cstring,addr error)
  freeError(error)
  if result==nil: invalid()
  g_dbus_connection_set_exit_on_close(result,0)

proc stopMonitor() {.raises: [].}
proc relay(c: ptr GDBusConnection; member: BorrowedGText; parameters: ptr GVariant) {.cdecl, raises: [].}
proc done(source: ptr GObject; res: ptr GAsyncResult; data: pointer) {.cdecl, raises: [].}
proc workerDone(source: ptr GObject; res: ptr GAsyncResult; data: pointer) {.cdecl, raises: [].}

proc retire(sender: string) =
  if not clients.hasKey(sender): return
  let client=clients[sender]
  clients.del(sender)
  g_dbus_connection_signal_unsubscribe(client.connection,client.subscription)
  if g_dbus_connection_is_closed(client.connection)==0:
    g_dbus_connection_close(client.connection,nil,nil,nil)
  g_object_unref(client.connection)

proc clientFor(sender: string): ptr GDBusConnection =
  if clients.hasKey(sender):
    if g_dbus_connection_is_closed(clients[sender].connection)==0:
      return clients[sender].connection
    # A replacement connection would lose the upstream mount-dialog identity.
    # The caller must disconnect before a new identity can be established.
    invalid()
  if clients.len>=maxClients: invalid()
  result=openConnection()
  let sub=subscribe(result,upstream,path,iface,nil,relay)
  if sub==0:
    g_object_unref(result)
    invalid()
  clients[sender]=Client(connection:result,subscription:sub)

proc relay(c: ptr GDBusConnection; member: BorrowedGText; parameters: ptr GVariant) {.cdecl, raises: [].} =
  try:
    if stopping or parameters==nil or g_variant_get_size(parameters)>maxBytes: return
    let signalName = callbackText(member)
    if signalName=="NameOwnerChanged" and c==mainConnection:
      if not sameType(parameters,"(sss)"): return
      let owner=field(parameters,0)
      let old=field(parameters,1)
      let fresh=field(parameters,2)
      if owner==upstream and old.len>0 and old!=fresh:
        failed=true
        stopMonitor()
        return
      if fresh.len==0:
        for r in requests.values:
          if r.sender==owner and r.phase!=working: g_cancellable_cancel(r.cancel)
        listeners.excl(owner)
        retire(owner)
      return
    var signature=""
    for spec in signals:
      if spec[0]==signalName: signature="(" & spec[1] & ")";break
    if signature.len==0 or not sameType(parameters,signature) or field(parameters,0)!=upstream: return
    let dialog=signalName.startsWith("MountOp")
    if dialog==(c==mainConnection): return
    var dest=""
    if dialog:
      for sender,client in clients:
        if client.connection==c: dest=sender;break
      if dest.len==0: return
    var children = @[g_variant_ref_sink(g_variant_new_string(name))]
    defer:
      for child in children: unref(child)
    for i in 1..<int(g_variant_n_children(parameters)):
      children.add(g_variant_get_child_value(parameters,csize_t(i)))
    let body=g_variant_ref_sink(g_variant_new_tuple(addr children[0],csize_t(children.len)))
    defer: unref(body)
    if dialog:
      discard emitTo(dest,signalName,body)
    else:
      # Each List caller is an inventory subscriber. Direct delivery preserves
      # the receiver-specific D-Bus/AppArmor policy and avoids duplicate
      # broadcasts from the per-client mount-dialog connections.
      for listener in listeners:
        discard emitTo(listener,signalName,body)
  except CatchableError:
    logEvent("volume-monitor event=signal-delivery-failed")

proc closed(c: ptr GDBusConnection; remote: cint; err: ptr GError; data: pointer) {.cdecl, raises: [].} =
  if c==mainConnection:
    if not stopping: failed=true
    stopMonitor()
proc connectClosed(c: ptr GDBusConnection; cb: ClosedFn) {.importc:"volume_closed",nodecl.}
{.emit: """
typedef void (*VolumeClosed)(GDBusConnection *,gboolean,GError *,gpointer);
static void volume_closed(GDBusConnection *c,VolumeClosed cb) {
    g_signal_connect(c,"closed",G_CALLBACK(cb),NULL);
}
""".}

proc complete(id: uint) {.raises: [].} =
  var r: Request
  if not requests.take(id, r): return
  if r.cancel!=nil: g_object_unref(r.cancel)
  if r.process!=nil: g_object_unref(r.process)
  freeError(r.original)
  if id==removalId: removalId=0
  if stopping and requests.len==0: g_main_loop_quit(loop)

proc stopMonitor() {.raises: [].} =
  stopping=true
  # The worker may already be syncing; cancellation is only for bus calls.
  for r in requests.values:
    if r.phase!=working: g_cancellable_cancel(r.cancel)
  if requests.len==0: g_main_loop_quit(loop)

proc stopSignal(data: pointer): cint {.cdecl, raises: [].} =
  stopMonitor()
  # Keep both signal sources installed while the active worker drains.
  1

proc replyError(r: Request; error: ptr GError) =
  if error!=nil: g_dbus_method_invocation_return_gerror(r.inv,error)
  else: failure(r.inv,0,"volume monitor upstream call failed")

proc forward(id: uint; c: ptr GDBusConnection; member,signature: string; params: ptr GVariant; timeout: int) =
  let kind=g_variant_type_new(signature.cstring)
  defer: g_variant_type_free(kind)
  g_dbus_connection_call(c,upstream,path,iface,member.cstring,params,kind,0,cint(timeout),
    requests[id].cancel,done,cast[pointer](id))

proc workerDone(source: ptr GObject; res: ptr GAsyncResult; data: pointer) {.cdecl, raises: [].} =
  let id=cast[uint](data)
  let r=requests.getOrDefault(id)
  if r==nil: return
  var error: ptr GError
  defer: complete(id)
  defer: freeError(error)
  let ok=g_subprocess_wait_finish(r.process,res,addr error)!=0
  let success=ok and g_subprocess_get_successful(r.process)!=0
  if success:
    g_dbus_method_invocation_return_value(r.inv,nil)
  elif error!=nil: replyError(r,error)
  else: failure(r.inv,0,"External-drive sync/removal failed. Close files and retry; the drive was not force-unmounted.")
  logEvent("volume-monitor event=removal-finished success=" & $success)

proc done(source: ptr GObject; res: ptr GAsyncResult; data: pointer) {.cdecl, raises: [].} =
  let id=cast[uint](data)
  let r=requests.getOrDefault(id)
  if r==nil: return
  var error: ptr GError
  let value=g_dbus_connection_call_finish(cast[ptr GDBusConnection](source),res,addr error)
  defer:
    unref(value)
    freeError(error)
  try:
    case r.phase
    of forwarded:
      if r.member=="VolumeMount" and not stopping and g_cancellable_is_cancelled(r.cancel)==0 and
          r.identifier.len in 1..512 and (value!=nil or alreadyMounted(error)!=0):
        # The operation completes on its dedicated dialog connection.
        # Request the snapshot on the inventory subscription connection so
        # earlier inventory signals and its reply retain their bus ordering.
        # Publish verified records before replying to the initiating client.
        r.original=error;error=nil
        r.phase=reconcile
        forward(id,mainConnection,"List",listSignature,nil,controlTimeout)
        return
      elif value!=nil:
        if g_variant_get_size(value)>maxBytes: failure(r.inv,4,"volume-monitor response exceeds its limit")
        elif r.member=="List" and not validInventory(value): failure(r.inv,4,"volume-monitor inventory exceeds its limit")
        else: g_dbus_method_invocation_return_value(r.inv,value)
      else: replyError(r,error)
    of reconcile:
      if not stopping and g_cancellable_is_cancelled(r.cancel)==0 and value!=nil and
          reconcileMounted(r.sender,r.identifier,value):
        g_dbus_method_invocation_return_value(r.inv,nil)
      elif r.original==nil:
        # A successful upstream operation must not become a retryable mount
        # error (e.g. unlocking media that changes the volume identifier).
        logEvent("volume-monitor event=mount-inventory-not-confirmed")
        g_dbus_method_invocation_return_value(r.inv,nil)
      else: replyError(r,r.original)
    of inventory:
      if stopping or g_cancellable_is_cancelled(r.cancel)!=0:
        failure(r.inv,5,"device removal was cancelled before starting")
      elif value==nil: replyError(r,error)
      else:
        let command=removalCommand(r.member,r.identifier,value)
        let argv=allocCStringArray(command)
        let env=allocCStringArray(@["PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:__INSTALLER_PATH_DIR_BIN__",
          "LANG=C.UTF-8","LC_ALL=C.UTF-8","XDG_RUNTIME_DIR=" & runtime,"DBUS_SESSION_BUS_ADDRESS=" & address])
        defer: deallocCStringArray(argv); deallocCStringArray(env)
        r.process=spawn(argv,env,addr error)
        if r.process==nil: replyError(r,error)
        else:
          r.phase=working
          g_subprocess_wait_async(r.process,nil,workerDone,data)
          logEvent("volume-monitor event=removal-started")
          if r.dialog.len>0:
            discard g_dbus_connection_emit_signal(mainConnection,r.sender.cstring,path,iface,
              "MountOpShowUnmountProgress",g_variant_new("(sssxx)",name.cstring,r.dialog.cstring,
                "Writing data and safely removing the external drive…".cstring,-1'i64,0'i64),nil)
          return
    of working: invalid()
  except CatchableError:
    if r.phase==working:
      # Worker completion still owns the invocation and removal reservation.
      logEvent("volume-monitor event=removal-progress-failed")
      return
    failure(r.inv,6,"invalid or stale external-drive inventory")
  complete(id)

proc methodCall(sender,member: BorrowedGText; params: ptr GVariant; inv: ptr GDBusMethodInvocation) {.cdecl, raises: [].} =
  var id:uint
  try:
    if stopping: failure(inv,2,"the device monitor is stopping");return
    if cast[pointer](sender)==nil or g_dbus_is_unique_name(sender)==0 or params==nil or g_variant_get_size(params)>maxBytes:
      failure(inv,1,"invalid volume-monitor request");return
    let methodName = callbackText(member)
    let owner = callbackText(sender)
    var input,output:string
    var known=false
    for spec in methods:
      if spec[0]==methodName:
        input="(" & spec[1] & ")";output="(" & spec[2] & ")";known=true;break
    if not known or not sameType(params,input):
      failure(inv,1,"invalid volume-monitor method");return
    if methodName=="CancelOperation" and removalId!=0:
      let r=requests[removalId]
      if r.sender==owner and r.cancelId==field(params,0):
        let cancel=r.phase==inventory
        if cancel: g_cancellable_cancel(r.cancel)
        g_dbus_method_invocation_return_value(inv,g_variant_new("(b)",(if cancel: 1.cint else: 0.cint)))
        return
    if requests.len>=maxPending:
      failure(inv,3,"too many volume-monitor requests");return
    if methodName=="List":
      if owner notin listeners and listeners.len>=maxClients:
        failure(inv,3,"too many volume-monitor listeners");return
      listeners.incl(owner)
    let r=Request(inv:inv,sender:owner,member:methodName,phase:forwarded)
    var connection=mainConnection
    if methodName in removals:
      r.identifier=field(params,0);r.cancelId=field(params,1);r.dialog=field(params,3)
      if unsignedField(params,2)!=0 or r.identifier.len notin 1..512 or r.cancelId.len>512 or r.dialog.len>512:
        failure(inv,1,"forced or invalid removal is not supported");return
      if removalId!=0:
        failure(inv,3,"an external-drive operation is already running");return
      r.phase=inventory
    elif methodName notin ["List","IsSupported"]:
      if methodName=="VolumeMount":
        r.identifier=field(params,0)
        if r.identifier.len notin 1..512:
          failure(inv,1,"invalid volume identifier");return
      connection=clientFor(owner)
    if serial==high(uint): serial=0
    inc serial
    while requests.hasKey(serial): inc serial
    id=serial
    r.cancel=g_cancellable_new()
    requests[id]=r
    if r.phase==inventory:
      removalId=id
      forward(id,mainConnection,"List",listSignature,nil,controlTimeout)
    else:
      forward(id,connection,methodName,output,params,if methodName=="VolumeMount": operationTimeout else: controlTimeout)
  except CatchableError:
    failure(inv,3,"cannot admit volume-monitor request")
    if id!=0 and requests.hasKey(id): complete(id)

proc syncCall(destination,objectPath,interfaceName,member,signature:string; parameters: ptr GVariant=nil): ptr GVariant =
  var error:ptr GError
  let kind=g_variant_type_new(signature.cstring)
  defer: g_variant_type_free(kind)
  result=g_dbus_connection_call_sync(mainConnection,destination.cstring,objectPath.cstring,interfaceName.cstring,
    member.cstring,parameters,kind,0,controlTimeout,nil,addr error)
  freeError(error)
  if result==nil: invalid()

proc selfTest():int =
  var error:ptr GError
  let info=g_dbus_node_info_new_for_xml(xml().cstring,addr error)
  freeError(error)
  if info==nil: return 1
  g_dbus_node_info_unref(info)
  if not validDevice(devicePrefix & "sdb1"): return 1
  for leaf in ["..","mapper/crypt","x;bad","",repeat('a',129)]:
    if validDevice(devicePrefix & leaf): return 1
  let kind=g_variant_type_new(listSignature.cstring)
  defer: g_variant_type_free(kind)
  let v="('volume1','Data','','','uuid','',true,false,'','mount1',{},'',{})"
  let m="('mount1','Data','','','uuid','file:///run/media/fixture/Data',true,'volume1',[],'',{})"
  for (mounts,expected) in [(m,true),("",false),(m & "," & m,false),
      (m.replace("'volume1'","'other'"),false),
      (m.replace("file:///run/media/fixture/Data","smb://fixture/Data"),false)]:
    let input="([],[" & v & "],[" & mounts & "])"
    error=nil
    let snapshot=parseComplete(kind,input.cstring,addr error)
    freeError(error)
    if snapshot==nil: return 1
    let pair=mountedPair("volume1",snapshot)
    let stale=mountedPair("stale",snapshot)
    let correct=(pair.vol!=nil)==expected and stale.vol==nil
    unref(pair.vol); unref(pair.mnt)
    unref(stale.vol); unref(stale.mnt); unref(snapshot)
    if not correct: return 1
  # The bridge must reject malformed input and a valid prefix with junk.
  for input in ["(", "([],[],[]) trailing"]:
    error=nil
    let snapshot=parseComplete(kind,input.cstring,addr error)
    let rejected=snapshot==nil and error!=nil
    unref(snapshot)
    freeError(error)
    if not rejected: return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]: return selfTest()
  if args == @["--installer-contract"]: stdout.writeLine(xml());return 0
  if args.len!=0 or getuid()==0 or getuid()!=geteuid(): return 1
  runtime=runtimeBase / $getuid()
  address="unix:path=" & runtime / "bus"
  loop=g_main_loop_new(nil,0)
  defer: g_main_loop_unref(loop)
  mainConnection=openConnection()
  defer:
    var owners:seq[string]
    for owner in clients.keys: owners.add(owner)
    for owner in owners: retire(owner)
    if g_dbus_connection_is_closed(mainConnection)==0:
      discard g_dbus_connection_close_sync(mainConnection,nil,nil)
    g_object_unref(mainConnection)
  connectClosed(mainConnection,closed)
  let upstreamSubscription=subscribe(mainConnection,upstream,path,iface,nil,relay)
  let ownerSubscription=subscribe(mainConnection,dbus,dbusPath,dbus,"NameOwnerChanged",relay)
  if upstreamSubscription==0 or ownerSubscription==0: return 1
  defer:
    g_dbus_connection_signal_unsubscribe(mainConnection,upstreamSubscription)
    g_dbus_connection_signal_unsubscribe(mainConnection,ownerSubscription)
  var error:ptr GError
  let info=g_dbus_node_info_new_for_xml(xml().cstring,addr error)
  freeError(error)
  if info==nil: return 1
  defer: g_dbus_node_info_unref(info)
  error=nil
  let registration=register(mainConnection,path,info,methodCall,addr error)
  freeError(error)
  if registration==0: return 1
  defer: discard g_dbus_connection_unregister_object(mainConnection,registration)
  let supported=syncCall(upstream,path,iface,"IsSupported","(b)")
  let ok=boolField(supported)
  unref(supported)
  if not ok: return 1
  let owned=syncCall(dbus,dbusPath,dbus,"RequestName","(u)",g_variant_new("(su)",name.cstring,4'u32))
  let status=unsignedField(owned,0)
  unref(owned)
  if status notin [1'u32,4'u32]: return 1
  let termSource=g_unix_signal_add(SIGTERM,stopSignal,nil)
  if termSource==0: return 1
  defer: discard g_source_remove(termSource)
  let intSource=g_unix_signal_add(SIGINT,stopSignal,nil)
  if intSource==0: return 1
  defer: discard g_source_remove(intSource)
  g_main_loop_run(loop)
  if failed: 1 else: 0

try: quit(main())
except CatchableError:
  logEvent("volume-monitor event=monitor-failed")
  quit(1)
