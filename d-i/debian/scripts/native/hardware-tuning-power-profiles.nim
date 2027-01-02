# Unprivileged native Power Profiles API. Only the existing credential-
# checked broker can change hardware; all socket traffic is bounded and
# serialized in one GLib context. A live socket, never a PID, owns each hold.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Power Profiles target".}
import std/[deques,json,monotimes,os,posix,sets,strutils,tables]
from std/unicode import validateUtf8

type
  GDBusConnection {.importc,header:"<gio/gio.h>",incompleteStruct.} = object
  GDBusMethodInvocation {.importc,header:"<gio/gio.h>",incompleteStruct.} = object
  GDBusNodeInfo {.importc,header:"<gio/gio.h>",incompleteStruct.} = object
  GVariant {.importc,header:"<glib.h>",incompleteStruct.} = object
  GVariantBuilder {.importc,header:"<glib.h>",incompleteStruct.} = object
  GVariantType {.importc,header:"<glib.h>",incompleteStruct.} = object
  GError {.importc,header:"<glib.h>",incompleteStruct.} = object
  GMainLoop {.importc,header:"<glib.h>",incompleteStruct.} = object
  SourceFn = proc(data:pointer):cint {.cdecl, raises: [].}
  FdFn = proc(fd,condition:cint; data:pointer):cint {.cdecl, raises: [].}
  MethodFn = proc(sender,path,iface,member:cstring; value:ptr GVariant; inv:ptr GDBusMethodInvocation) {.cdecl, raises: [].}
  OwnerFn = proc(value:ptr GVariant) {.cdecl, raises: [].}
  ClosedFn = proc(c:ptr GDBusConnection; remote:cint; error:ptr GError; data:pointer) {.cdecl, raises: [].}

{.push importc,header:"<gio/gio.h>".}
proc g_main_loop_new(context:pointer; running:cint):ptr GMainLoop
proc g_main_loop_run(loop:ptr GMainLoop)
proc g_main_loop_quit(loop:ptr GMainLoop)
proc g_main_loop_unref(loop:ptr GMainLoop)
proc g_object_unref(obj:pointer)
proc g_error_free(error:ptr GError)
proc g_source_remove(id:cuint):cint
proc g_idle_add(cb:SourceFn; data:pointer):cuint
proc g_timeout_add(interval:cuint; cb:SourceFn; data:pointer):cuint
proc g_timeout_add_seconds(interval:cuint; cb:SourceFn; data:pointer):cuint
proc g_dbus_connection_set_exit_on_close(c:ptr GDBusConnection; enabled:cint)
proc g_dbus_connection_is_closed(c:ptr GDBusConnection):cint
proc g_dbus_connection_close_sync(c:ptr GDBusConnection; cancel:pointer; error:ptr ptr GError):cint
proc g_dbus_connection_unregister_object(c:ptr GDBusConnection; id:cuint):cint
proc g_dbus_connection_signal_unsubscribe(c:ptr GDBusConnection; id:cuint)
proc g_dbus_connection_call_sync(c:ptr GDBusConnection; dest,path,iface,member:cstring; params:ptr GVariant;
  replyType:ptr GVariantType; flags,timeout:cint; cancel:pointer; error:ptr ptr GError):ptr GVariant
proc g_dbus_connection_emit_signal(c:ptr GDBusConnection; dest,path,iface,member:cstring; params:ptr GVariant; error:ptr ptr GError):cint
proc g_dbus_method_invocation_return_value(inv:ptr GDBusMethodInvocation; value:ptr GVariant)
proc g_dbus_method_invocation_return_dbus_error(inv:ptr GDBusMethodInvocation; name,message:cstring)
proc g_dbus_node_info_new_for_xml(xml:cstring; error:ptr ptr GError):ptr GDBusNodeInfo
proc g_dbus_node_info_unref(info:ptr GDBusNodeInfo)
proc g_variant_type_new(signature:cstring):ptr GVariantType
proc g_variant_type_free(kind:ptr GVariantType)
proc g_variant_new(signature:cstring):ptr GVariant {.varargs.}
proc g_variant_new_string(value:cstring):ptr GVariant
proc g_variant_new_boolean(value:cint):ptr GVariant
proc g_variant_get_child_value(value:ptr GVariant; index:csize_t):ptr GVariant
proc g_variant_get_variant(value:ptr GVariant):ptr GVariant
proc g_variant_get_uint32(value:ptr GVariant):uint32
proc g_variant_get_boolean(value:ptr GVariant):cint
proc g_variant_get_size(value:ptr GVariant):csize_t
proc g_variant_unref(value:ptr GVariant)
proc g_variant_builder_new(kind:ptr GVariantType):ptr GVariantBuilder
proc g_variant_builder_add_value(builder:ptr GVariantBuilder; value:ptr GVariant)
proc g_variant_builder_end(builder:ptr GVariantBuilder):ptr GVariant
proc g_variant_builder_unref(builder:ptr GVariantBuilder)
{.pop.}
proc g_unix_signal_add(signum:cint; cb:SourceFn; data:pointer):cuint {.importc,header:"<glib-unix.h>".}

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <gio/gio.h>
#include <glib-unix.h>

typedef void (*PowerMethod)(char *,char *,char *,char *,GVariant *,GDBusMethodInvocation *);
typedef void (*PowerOwner)(GVariant *);
typedef void (*PowerClosed)(GDBusConnection *,gboolean,GError *,gpointer);
typedef int (*PowerFd)(int,int,void *);
static PowerMethod pp_method;
static PowerOwner pp_owner;
static void pp_method_bridge(GDBusConnection *c,const gchar *sender,const gchar *path,
        const gchar *iface,const gchar *member,GVariant *value,GDBusMethodInvocation *inv,gpointer data) {
    (void)c;(void)data;pp_method((char *)sender,(char *)path,(char *)iface,(char *)member,value,inv);
}
static guint pp_register(GDBusConnection *c,const char *path,GDBusNodeInfo *info,
        int index,PowerMethod cb,GError **error) {
    static const GDBusInterfaceVTable vtable={.method_call=pp_method_bridge};
    pp_method=cb;
    return g_dbus_connection_register_object(c,path,info->interfaces[index],&vtable,NULL,NULL,error);
}
static void pp_owner_bridge(GDBusConnection *c,const gchar *sender,const gchar *path,
        const gchar *iface,const gchar *member,GVariant *value,gpointer data) {
    (void)c;(void)sender;(void)path;(void)iface;(void)member;(void)data;pp_owner(value);
}
static guint pp_subscribe(GDBusConnection *c,PowerOwner cb) {
    pp_owner=cb;
    return g_dbus_connection_signal_subscribe(c,"org.freedesktop.DBus","org.freedesktop.DBus",
      "NameOwnerChanged","/org/freedesktop/DBus",NULL,G_DBUS_SIGNAL_FLAGS_NONE,pp_owner_bridge,NULL,NULL);
}
static void pp_closed(GDBusConnection *c,PowerClosed cb) {
    g_signal_connect(c,"closed",G_CALLBACK(cb),NULL);
}
static GDBusConnection *pp_bus(const char *address,GError **error) {
    return g_dbus_connection_new_for_address_sync(address,
      G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT|G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
      NULL,NULL,error);
}
static char *pp_string(GVariant *value) { return (char *)g_variant_get_string(value,NULL); }
static char *pp_type(GVariant *value) { return (char *)g_variant_get_type_string(value); }
/* Two callback slots, each with a header-checked C enum bridge. */
static PowerFd pp_job_callback,pp_hold_callback;
static gboolean pp_job_watch(gint fd,GIOCondition condition,gpointer data) {
    return pp_job_callback(fd,(int)condition,data);
}
static gboolean pp_hold_watch(gint fd,GIOCondition condition,gpointer data) {
    return pp_hold_callback(fd,(int)condition,data);
}
static guint pp_watch(int fd,int writing,int hold,PowerFd cb,gpointer data) {
    GIOCondition mask=(writing?G_IO_OUT:G_IO_IN)|G_IO_ERR|G_IO_HUP|G_IO_NVAL;
    if (hold) {
        pp_hold_callback=cb;
        return g_unix_fd_add(fd,mask,pp_hold_watch,data);
    }
    pp_job_callback=cb;
    return g_unix_fd_add(fd,mask,pp_job_watch,data);
}
static int pp_connect(const char *path,uid_t expected_uid) {
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    size_t n=strlen(path);
    if (!n || n>=sizeof(address.sun_path)) return -1;
    memcpy(address.sun_path,path,n+1);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return -1;
    struct ucred peer={0};
    socklen_t len=sizeof(peer);
    if (connect(fd,(struct sockaddr *)&address,
                offsetof(struct sockaddr_un,sun_path)+n+1) ||
        getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
        len!=sizeof(peer) || peer.uid!=expected_uid) { close(fd);return -1; }
    return fd;
}
static ssize_t pp_send(int fd,const void *data,size_t len) {
    return send(fd,data,len,MSG_NOSIGNAL);
}
static ssize_t pp_receive(int fd,void *data,size_t len) {
    return recv(fd,data,len,MSG_DONTWAIT);
}
static int pp_dead(int fd) {
    char value;
    ssize_t n=recv(fd,&value,1,MSG_DONTWAIT|MSG_PEEK);
    return n>=0 || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR);
}
""".}
proc register(c:ptr GDBusConnection; path:cstring; info:ptr GDBusNodeInfo; index:cint; cb:MethodFn; error:ptr ptr GError):cuint {.importc:"pp_register",nodecl.}
proc subscribe(c:ptr GDBusConnection; cb:OwnerFn):cuint {.importc:"pp_subscribe",nodecl.}
proc connectClosed(c:ptr GDBusConnection; cb:ClosedFn) {.importc:"pp_closed",nodecl.}
proc connectBus(address:cstring; error:ptr ptr GError):ptr GDBusConnection {.importc:"pp_bus",nodecl.}
proc vString(value:ptr GVariant):cstring {.importc:"pp_string",nodecl.}
proc vType(value:ptr GVariant):cstring {.importc:"pp_type",nodecl.}
proc watchFd(fd,writing,hold:cint; cb:FdFn; data:pointer):cuint {.importc:"pp_watch",nodecl.}
proc openBroker(path:cstring; uid:Uid):cint {.importc:"pp_connect",nodecl.}
proc sendBytes(fd:cint; data:pointer; size:csize_t):int {.importc:"pp_send",nodecl.}
proc receiveBytes(fd:cint; data:pointer; size:csize_t):int {.importc:"pp_receive",nodecl.}
proc dead(fd:cint):cint {.importc:"pp_dead",nodecl.}

const
  brokerPath = "__INSTALLER_PATH_DIR_RUN__/hardware-tuning/control.sock"
  brokerUid = Uid(0)
  busAddress = "unix:path=__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
  paths = ["/org/freedesktop/UPower/PowerProfiles","/net/hadess/PowerProfiles"]
  interfaces = ["org.freedesktop.UPower.PowerProfiles","net.hadess.PowerProfiles"]
  propertiesIface = "org.freedesktop.DBus.Properties"
  dbus = "org.freedesktop.DBus"
  propertyNames = ["ActiveProfile","PerformanceInhibited","PerformanceDegraded","Profiles","Actions",
    "ActionsInfo","ActiveProfileHolds","Version","BatteryAware"]
  profiles = ["power-saver","balanced","performance"]
  maxBytes = 4*1024*1024
  maxQueue = 8
  maxHolds = 32
  propertiesXml = "<interface name=\"org.freedesktop.DBus.Properties\"><method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method><method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method><method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"in\"/></method><signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal></interface>"


type
  Status = object
    active,degraded:string
    generation:BiggestInt
  JobKind = enum statusQuery,changeProfile,holdProfile
  Job {.acyclic.} = ref object
    kind:JobKind
    inv:ptr GDBusMethodInvocation
    sender,objectPath,profile,reason,application:string
    deadline:int64
  Hold = object
    fd:cint
    watch:cuint
    generation:BiggestInt
    sender,objectPath,profile,reason,application:string
  Parser = object
    data:string
    at,nodes:int

var
  loop:ptr GMainLoop
  bus:ptr GDBusConnection
  state:Status
  holds=initOrderedTable[uint32,Hold]()
  queue=initDeque[Job]()
  active:Job
  activeFd = -1.cint
  fdSource,deadlineSource,idleSource,pollSource:cuint
  sent:int
  outgoing,incoming:string
  cookie:uint32
  ready,stopping,failed,startupOk,statusPending,unavailable:bool

proc invalid() {.noreturn.} = raise newException(ValueError,"invalid power profile broker contract")
proc nowMs():int64 = getMonoTime().ticks div 1_000_000
proc closeFd(fd:cint) =
  if fd>=0: discard posix.close(fd)
proc removeSource(id:var cuint) =
  if id!=0:
    discard g_source_remove(id)
    id=0
proc unref(value:ptr GVariant) =
  if value!=nil: g_variant_unref(value)
proc freeError(error:ptr GError) =
  if error!=nil: g_error_free(error)
proc textField(value:ptr GVariant; index:int):string =
  let child=g_variant_get_child_value(value,csize_t(index))
  defer: unref(child)
  if $vType(child)!="s": invalid()
  $vString(child)
proc uintField(value:ptr GVariant; index:int):uint32 =
  let child=g_variant_get_child_value(value,csize_t(index))
  defer: unref(child)
  g_variant_get_uint32(child)
proc backendProfile(profile:string):string =
  case profile
  of "power-saver": "silent"
  of "balanced","performance": profile
  else: invalid()

# Strict framing and duplicate-key validation before the typed JSON tree.
# The broker generates JSON from a bounded root-owned control service; no
# executable grammar, unbounded nesting, alternate number syntax or keys
# that differ only by JSON escape spelling are accepted.
proc peek(p:Parser):char {.inline.} =
  result = '\0'
  if p.at >= 0 and p.at < p.data.len:
    result = p.data[p.at]
proc ws(p:var Parser) =
  while p.at<p.data.len and p.data[p.at] in {' ','\t','\r','\n'}: inc p.at
proc expect(p:var Parser; ch:char) =
  if p.at>=p.data.len or p.data[p.at]!=ch: invalid()
  inc p.at
proc quoted(p:var Parser; decode:bool):string =
  let start=p.at
  p.expect('"')
  while p.at<p.data.len:
    let ch=p.data[p.at]
    inc p.at
    if ch=='"':
      if decode: return parseJson(p.data[start..<p.at]).getStr()
      return ""
    if ord(ch)<32: invalid()
    if ch=='\\':
      if p.at >= p.data.len: invalid()
      let escaped=p.data[p.at]
      inc p.at
      if escaped=='u':
        if p.data.len - p.at < 4: invalid()
        let endPos = p.at + 4
        while p.at < endPos:
          if p.data[p.at] notin {'0'..'9','a'..'f','A'..'F'}: invalid()
          inc p.at
      elif escaped notin {'"','\\','/','b','f','n','r','t'}: invalid()
  invalid()
proc number(p:var Parser) =
  if p.peek()=='-': inc p.at
  if p.peek()=='0': inc p.at
  else:
    if p.peek() notin {'1'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek()=='.':
    inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek() in {'e','E'}:
    inc p.at
    if p.peek() in {'+','-'}: inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
proc scan(p:var Parser; depth:int) =
  if depth>64 or p.nodes>=250000: invalid()
  inc p.nodes
  p.ws()
  case p.peek()
  of '{':
    inc p.at
    p.ws()
    var keys=initHashSet[string]()
    if p.peek()!='}':
      while true:
        p.ws()
        let key=p.quoted(true)
        if key in keys: invalid()
        keys.incl(key)
        p.ws();p.expect(':')
        p.scan(depth+1)
        p.ws()
        if p.peek()=='}': break
        p.expect(',')
    p.expect('}')
  of '[':
    inc p.at
    p.ws()
    if p.peek()!=']':
      while true:
        p.scan(depth+1)
        p.ws()
        if p.peek()==']': break
        p.expect(',')
    p.expect(']')
  of '"': discard p.quoted(false)
  of 't':
    for ch in "true": p.expect(ch)
  of 'f':
    for ch in "false": p.expect(ch)
  of 'n':
    for ch in "null": p.expect(ch)
  of '-', '0'..'9': p.number()
  else: invalid()
proc strictJson(data:string):JsonNode =
  if data.len==0 or data.len>maxBytes or validateUtf8(data) != -1: invalid()
  var parser=Parser(data:data)
  parser.scan(0)
  parser.ws()
  if parser.at!=data.len: invalid()
  parseJson(data)

proc truthy(node:JsonNode):bool =
  if node==nil: return false
  case node.kind
  of JNull: return false
  of JBool: return node.getBool()
  of JString: return node.getStr().len>0
  of JArray,JObject: return node.len>0
  else: invalid()

proc decodeStatus(data:string):Status =
  let reply=strictJson(data)
  if reply.kind!=JObject or not reply.hasKey("ok") or reply["ok"].kind!=JBool or not reply["ok"].getBool(): invalid()
  let s=reply["result"]
  if s.kind!=JObject or s["power_profiles_api"].kind!=JBool or not s["power_profiles_api"].getBool() or
      s["vendors"].kind!=JArray or s["power_generation"].kind!=JInt or s["faults"].kind!=JObject or
      s["applied"].kind!=JObject: invalid()
  var intel=false
  for vendor in s["vendors"]:
    if vendor.kind!=JString: invalid()
    if vendor.getStr()=="intel": intel=true
  if not intel: invalid()
  result.generation=s["power_generation"].getBiggestInt()
  if result.generation<0: invalid()
  let applied=s["applied"]["intel"]
  if applied.kind==JNull: result.active="balanced"
  elif applied.kind==JString:
    case applied.getStr()
    of "silent": result.active="power-saver"
    of "balanced": result.active="balanced"
    of "high","performance": result.active="performance"
    else: invalid()
  else: invalid()
  var thermal=false
  for reason in s["faults"].fields.values:
    if reason.kind!=JString: invalid()
    if "thermal" in reason.getStr().toLowerAscii(): thermal=true
  if truthy(s{"recovery_pending"}) or truthy(s{"policy_release_pending"}): result.degraded="unavailable"
  elif s["faults"].len>0: result.degraded=if thermal: "high-operating-temperature" else: "hardware-fault"

proc xml(index:int):string =
  result="<node>" & propertiesXml & "<interface name=\"" & interfaces[index] & "\">"
  result.add("<method name=\"HoldProfile\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"u\" direction=\"out\"/></method>")
  result.add("<method name=\"ReleaseProfile\"><arg type=\"u\" direction=\"in\"/></method><method name=\"SetActionEnabled\"><arg type=\"s\" direction=\"in\"/><arg type=\"b\" direction=\"in\"/></method><signal name=\"ProfileReleased\"><arg type=\"u\"/></signal>")
  for key in propertyNames:
    let signature=case key
      of "Profiles","ActionsInfo","ActiveProfileHolds": "aa{sv}"
      of "Actions": "as"
      of "BatteryAware": "b"
      else: "s"
    let mode=if key in ["ActiveProfile","BatteryAware"]: "readwrite" else: "read"
    result.add("<property name=\"" & key & "\" type=\"" & signature & "\" access=\"" & mode & "\"/>")
  result.add("</interface></node>")

proc builder(signature:string):ptr GVariantBuilder =
  let kind=g_variant_type_new(signature.cstring)
  defer: g_variant_type_free(kind)
  g_variant_builder_new(kind)
proc dictionary(items:seq[(string,string)]):ptr GVariant =
  let b=builder("a{sv}")
  defer: g_variant_builder_unref(b)
  for item in items:
    g_variant_builder_add_value(b,g_variant_new("{sv}",item[0].cstring,g_variant_new_string(item[1].cstring)))
  g_variant_builder_end(b)
proc property(key:string):ptr GVariant =
  case key
  of "ActiveProfile": g_variant_new_string(state.active.cstring)
  of "PerformanceInhibited": g_variant_new_string("")
  of "PerformanceDegraded": g_variant_new_string(if unavailable: "unavailable".cstring else: state.degraded.cstring)
  of "Version": g_variant_new_string("hardware-tuning-1")
  of "BatteryAware": g_variant_new_boolean(1)
  of "Actions","ActionsInfo","Profiles","ActiveProfileHolds":
    let b=builder(if key=="Actions": "as" else: "aa{sv}")
    defer: g_variant_builder_unref(b)
    if key=="Profiles":
      for profile in profiles:
        g_variant_builder_add_value(b,dictionary(@[("Profile",profile),("Driver","hardware-tuning")]))
    elif key=="ActiveProfileHolds":
      for h in holds.values:
        g_variant_builder_add_value(b,dictionary(@[("Profile",h.profile),("Reason",h.reason),("ApplicationId",h.application)]))
    g_variant_builder_end(b)
  else: invalid()
proc allProperties():ptr GVariant =
  let b=builder("a{sv}")
  defer: g_variant_builder_unref(b)
  for key in propertyNames:
    g_variant_builder_add_value(b,g_variant_new("{sv}",key.cstring,property(key)))
  g_variant_builder_end(b)

proc changed() {.raises: [].} =
  if not ready or stopping: return
  try:
    for i in 0..<paths.len:
      discard g_dbus_connection_emit_signal(bus,nil,paths[i].cstring,propertiesIface,"PropertiesChanged",
        g_variant_new("(s@a{sv}@as)",interfaces[i].cstring,allProperties(),property("Actions")),nil)
  except CatchableError:
    discard
proc failure(inv:ptr GDBusMethodInvocation; kind,message:string) =
  if inv!=nil:
    let errName = "org.freedesktop.DBus.Error." & kind
    g_dbus_method_invocation_return_dbus_error(inv,errName.cstring,message.cstring)
proc syncBus(member,signature:string; parameters:ptr GVariant):ptr GVariant =
  var error:ptr GError
  let kind=g_variant_type_new(signature.cstring)
  defer: g_variant_type_free(kind)
  result=g_dbus_connection_call_sync(bus,dbus,"/org/freedesktop/DBus",dbus,member.cstring,parameters,kind,0,2000,nil,addr error)
  freeError(error)
proc authorized(sender:string):bool {.raises: [].} =
  if sender.len==0 or sender[0]!=':': return false
  let reply=syncBus("GetConnectionUnixUser","(u)",g_variant_new("(s)",sender.cstring))
  if reply==nil: return false
  defer: unref(reply)
  try:
    uintField(reply,0) in [0'u32,uint32(getuid())]
  except CatchableError:
    false

proc requestStatus() {.raises: [].}
proc schedule() {.raises: [].}
proc finish(ok:bool; status:Status) {.raises: [].}
proc jobEvent(fd,condition:cint; data:pointer):cint {.cdecl, raises: [].}
proc holdEvent(fd,condition:cint; data:pointer):cint {.cdecl, raises: [].}

proc release(id:uint32; notify:bool) {.raises: [].} =
  if not holds.hasKey(id): return
  var h = holds.getOrDefault(id)
  holds.del(id)
  removeSource(h.watch)
  closeFd(h.fd)
  if notify and ready and not stopping:
    let index=paths.find(h.objectPath)
    if index>=0:
      discard g_dbus_connection_emit_signal(bus,h.sender.cstring,h.objectPath.cstring,interfaces[index].cstring,
        "ProfileReleased",g_variant_new("(u)",id),nil)

proc holdEvent(fd,condition:cint; data:pointer):cint {.cdecl, raises: [].} =
  let id=uint32(cast[uint](data))
  if not holds.hasKey(id): return 0
  var h = holds.getOrDefault(id)
  if h.fd != fd: return 0
  # The broker sends no bytes after a hold acknowledgement. Any readability,
  # error or hangup invalidates that lease, never triggers a mutation retry.
  h.watch = 0
  holds[id] = h
  release(id,true)
  changed()
  requestStatus()
  0

proc update(s:Status) =
  let before=state
  let wasUnavailable=unavailable
  state=s;unavailable=false
  var expired:seq[uint32]
  for id,h in holds:
    if h.generation!=state.generation or dead(h.fd)!=0: expired.add(id)
  for id in expired: release(id,true)
  if before!=state or wasUnavailable or expired.len>0: changed()

proc finish(ok:bool; status:Status) {.raises: [].} =
  if active==nil: return
  let job=active
  active=nil
  removeSource(fdSource)
  removeSource(deadlineSource)
  var fd=activeFd
  activeFd = -1
  outgoing.setLen(0);incoming.setLen(0);sent=0
  if job.kind==statusQuery: statusPending=false
  if ok:
    update(status)
    if job.kind==holdProfile:
      if stopping or holds.len>=maxHolds or not authorized(job.sender) or dead(fd)!=0:
        failure(job.inv,"Failed","Profile hold was lost or superseded.")
      else:
        if cookie==high(uint32): cookie=0
        inc cookie
        while holds.hasKey(cookie):
          if cookie==high(uint32): cookie=0
          inc cookie
        let watch=watchFd(fd,0,1,holdEvent,cast[pointer](uint(cookie)))
        if watch==0: failure(job.inv,"Failed","Cannot track the profile hold.")
        else:
          holds[cookie]=Hold(fd:fd,watch:watch,generation:status.generation,sender:job.sender,
            objectPath:job.objectPath,profile:job.profile,reason:job.reason,application:job.application)
          fd = -1
          changed()
          g_dbus_method_invocation_return_value(job.inv,g_variant_new("(u)",cookie))
    elif job.kind==changeProfile:
      g_dbus_method_invocation_return_value(job.inv,nil)
  else:
    if job.kind==statusQuery:
      if not unavailable:
        unavailable=true
        changed()
    else:
      failure(job.inv,"Failed","Custom tuning did not confirm completion; inspect hardware tuning status.")
  closeFd(fd)
  if not ready:
    startupOk=ok
    g_main_loop_quit(loop)
    return
  if not ok and job.kind!=statusQuery: requestStatus()
  schedule()

proc timeout(data:pointer):cint {.cdecl, raises: [].} =
  deadlineSource=0
  finish(false,Status())
  0

proc jobEvent(fd,condition:cint; data:pointer):cint {.cdecl, raises: [].} =
  if active==nil or fd!=activeFd: return 0
  try:
    if nowMs()>=active.deadline: invalid()
    if sent<outgoing.len:
      let count=sendBytes(fd,addr outgoing[sent],csize_t(outgoing.len-sent))
      if count<0:
        if osLastError() in [OSErrorCode(EAGAIN),OSErrorCode(EINTR)] and (condition and 56)==0: return 1
        invalid()
      if count==0: invalid()
      sent+=count
      if sent<outgoing.len: return 1
      fdSource=watchFd(fd,0,0,jobEvent,nil)
      if fdSource==0: invalid()
      return 0
    var buffer:array[65536,char]
    let count=receiveBytes(fd,addr buffer[0],csize_t(buffer.len))
    if count<0:
      if osLastError() in [OSErrorCode(EAGAIN),OSErrorCode(EINTR)] and (condition and 56)==0: return 1
      invalid()
    if count==0 or incoming.len+count>maxBytes: invalid()
    let previous=incoming.len
    incoming.setLen(previous+count)
    copyMem(addr incoming[previous],addr buffer[0],count)
    let newline=incoming.find('\n',previous)
    if newline<0: return 1
    if newline!=incoming.high: invalid()
    let confirmed=decodeStatus(incoming)
    fdSource=0
    finish(true,confirmed)
    0
  except CatchableError:
    fdSource=0
    finish(false,Status())
    0

proc startNext(data:pointer):cint {.cdecl, raises: [].} =
  idleSource=0
  if stopping or active!=nil or queue.len==0: return 0
  active=queue.popFirst()
  try:
    if active.deadline<=nowMs() or (active.kind!=statusQuery and not authorized(active.sender)): invalid()
    let body=case active.kind
      of statusQuery: %*{"action":"status"}
      of changeProfile: %*{"action":"power-profile","profile":backendProfile(active.profile)}
      of holdProfile: %*{"action":"power-hold","profile":backendProfile(active.profile)}
    outgoing= $body & "\n"
    activeFd=openBroker(brokerPath,brokerUid)
    if activeFd<0: invalid()
    deadlineSource=g_timeout_add(cuint(max(1'i64,active.deadline-nowMs())),timeout,nil)
    fdSource=watchFd(activeFd,1,0,jobEvent,nil)
    if deadlineSource==0 or fdSource==0: invalid()
  except CatchableError:
    finish(false,Status())
  0

proc schedule() {.raises: [].} =
  if not stopping and active==nil and queue.len>0 and idleSource==0:
    idleSource=g_idle_add(startNext,nil)

proc submit(job:Job):bool =
  if stopping or queue.len>=maxQueue: return false
  job.deadline=nowMs()+(if job.kind==statusQuery: 15000'i64 else: 360000'i64)
  queue.addLast(job)
  schedule()
  true
proc requestStatus() {.raises: [].} =
  if not statusPending and submit(Job(kind:statusQuery)): statusPending=true
proc poll(data:pointer):cint {.cdecl, raises: [].} =
  requestStatus()
  if stopping: 0 else: 1

proc validMetadata(value:string):bool =
  if value.len notin 1..512 or validateUtf8(value) != -1: return false
  for ch in value:
    if ord(ch)<32: return false
  true

proc call(sender,objectPath,iface,member:cstring; params:ptr GVariant; inv:ptr GDBusMethodInvocation) {.cdecl, raises: [].} =
  try:
    if stopping or params==nil or g_variant_get_size(params)>4096:
      failure(inv,"InvalidArgs","Invalid or oversized Power Profiles request.");return
    let owner = $sender
    let path = $objectPath
    let index=paths.find(path)
    let methodName = $member
    let interfaceName = $iface
    if index<0: invalid()
    if interfaceName==propertiesIface:
      if textField(params,0)!=interfaces[index]: invalid()
      if methodName=="GetAll":
        g_dbus_method_invocation_return_value(inv,g_variant_new("(@a{sv})",allProperties()))
        return
      let key=textField(params,1)
      if key notin propertyNames: invalid()
      if methodName=="Get":
        g_dbus_method_invocation_return_value(inv,g_variant_new("(v)",property(key)))
        return
      if methodName!="Set": invalid()
      if not authorized(owner):
        failure(inv,"AccessDenied","Only the configured desktop account may change profiles.");return
      let wrapped=g_variant_get_child_value(params,2)
      defer: unref(wrapped)
      let value=g_variant_get_variant(wrapped)
      defer: unref(value)
      if key=="ActiveProfile" and $vType(value)=="s" and $vString(value) in profiles:
        if not submit(Job(kind:changeProfile,inv:inv,sender:owner,profile: $vString(value))):
          failure(inv,"Failed","Profile controller busy; request was not sent.")
        return
      if key=="BatteryAware" and $vType(value)=="b" and g_variant_get_boolean(value)!=0:
        g_dbus_method_invocation_return_value(inv,nil)
        return
      invalid()
    if interfaceName!=interfaces[index]: invalid()
    if not authorized(owner):
      failure(inv,"AccessDenied","Only the configured desktop account may change profiles.");return
    case methodName
    of "HoldProfile":
      let profile=textField(params,0)
      let reason=textField(params,1)
      let application=textField(params,2)
      if profile notin ["power-saver","performance"] or not validMetadata(reason) or not validMetadata(application): invalid()
      if holds.len>=maxHolds or not submit(Job(kind:holdProfile,inv:inv,sender:owner,objectPath:path,
            profile:profile,reason:reason,application:application)):
        failure(inv,"Failed","Profile controller or hold inventory is full.")
    of "ReleaseProfile":
      let id=uintField(params,0)
      if not holds.hasKey(id) or holds[id].sender!=owner:
        failure(inv,"AccessDenied","Profile hold belongs to a different connection or is absent.");return
      release(id,false)
      changed();requestStatus()
      g_dbus_method_invocation_return_value(inv,nil)
    else: invalid()
  except CatchableError:
    failure(inv,"InvalidArgs","Unsupported Power Profiles request.")

proc ownerChanged(params:ptr GVariant) {.cdecl, raises: [].} =
  try:
    if params==nil or $vType(params)!="(sss)": return
    let owner=textField(params,0)
    if owner.len==0 or owner[0]!=':' or textField(params,2).len!=0: return
    var expired:seq[uint32]
    for id,h in holds:
      if h.sender==owner: expired.add(id)
    for id in expired: release(id,false)
    if expired.len>0:
      changed();requestStatus()
  except CatchableError:
    discard

proc stop(data:pointer):cint {.cdecl, raises: [].} =
  stopping=true
  g_main_loop_quit(loop)
  1
proc busClosed(c:ptr GDBusConnection; remote:cint; error:ptr GError; data:pointer) {.cdecl, raises: [].} =
  if not stopping: failed=true
  discard stop(nil)

proc selfTest():int =
  let fixture="{\"ok\":true,\"result\":{\"power_profiles_api\":true,\"vendors\":[\"intel\"],\"power_generation\":5,\"faults\":{},\"applied\":{\"intel\":\"silent\"},\"recovery_pending\":[],\"policy_release_pending\":\"\"}}"
  let value=decodeStatus(fixture)
  if value.active!="power-saver" or value.generation!=5 or value.degraded!="": return 1
  for bad in ["{\"ok\":true,\"\\u006fk\":false}", "{\"a\":NaN}", "{\"a\":1,}"]:
    var rejected=false
    try: discard strictJson(bad)
    except CatchableError: rejected=true
    if not rejected: return 1
  state=value
  for i in 0..<2:
    var error:ptr GError
    let info=g_dbus_node_info_new_for_xml(xml(i).cstring,addr error)
    freeError(error)
    if info==nil: return 1
    g_dbus_node_info_unref(info)
  unref(allProperties())
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]: return selfTest()
  if args.len!=0 or getuid()<1000 or geteuid()!=getuid(): return 1
  loop=g_main_loop_new(nil,0)
  defer: g_main_loop_unref(loop)
  let term=g_unix_signal_add(SIGTERM,stop,nil)
  let interrupt=g_unix_signal_add(SIGINT,stop,nil)
  if term==0 or interrupt==0: return 1
  defer:
    discard g_source_remove(term)
    discard g_source_remove(interrupt)
    removeSource(pollSource);removeSource(idleSource);removeSource(fdSource);removeSource(deadlineSource)
    closeFd(activeFd)
    var ids:seq[uint32]
    for id in holds.keys: ids.add(id)
    for id in ids: release(id,false)
  requestStatus()
  g_main_loop_run(loop)
  if stopping: return 0
  if not startupOk: return 1
  var error:ptr GError
  bus=connectBus(busAddress,addr error)
  freeError(error)
  if bus==nil: return 1
  defer:
    stopping=true
    if g_dbus_connection_is_closed(bus)==0: discard g_dbus_connection_close_sync(bus,nil,nil)
    g_object_unref(bus)
  g_dbus_connection_set_exit_on_close(bus,0)
  connectClosed(bus,busClosed)
  let subscription=subscribe(bus,ownerChanged)
  if subscription==0: return 1
  defer: g_dbus_connection_signal_unsubscribe(bus,subscription)
  var registrations:seq[cuint]
  defer:
    for registration in registrations: discard g_dbus_connection_unregister_object(bus,registration)
  for index in 0..<2:
    error=nil
    let info=g_dbus_node_info_new_for_xml(xml(index).cstring,addr error)
    freeError(error)
    if info==nil: return 1
    for interfaceIndex in 0..<2:
      error=nil
      let registration=register(bus,paths[index].cstring,info,cint(interfaceIndex),call,addr error)
      freeError(error)
      if registration==0:
        g_dbus_node_info_unref(info)
        return 1
      registrations.add(registration)
    g_dbus_node_info_unref(info)
  for interfaceName in interfaces:
    let reply=syncBus("RequestName","(u)",g_variant_new("(su)",interfaceName.cstring,4'u32))
    if reply==nil: return 1
    let acquired=uintField(reply,0)==1'u32
    unref(reply)
    if not acquired: return 1
  ready=true
  pollSource=g_timeout_add_seconds(5,poll,nil)
  if pollSource==0: return 1
  g_main_loop_run(loop)
  if failed: 1 else: 0

try: quit(main())
except CatchableError:
  stderr.writeLine("power_profiles outcome=failed reason=invalid-native-state")
  quit(1)
