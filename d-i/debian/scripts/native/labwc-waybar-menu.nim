# Native GTK popup lifecycle. The bounded one-shot parser retains exact
# GtkBuilder preparation and fixed action grammar; it never initializes GTK.
import std/[json,os,posix,sets,strutils,streams,xmlparser,xmltree]
import std/unicode as unicode
import desktop_picker_runtime
const
  gtk = "libgtk-3.so.0"
  gdk = "libgdk-3.so.0"
  layer = "libgtk-layer-shell.so.0"
  glib = "libglib-2.0.so.0"
  gobject = "libgobject-2.0.so.0"
  maxMonitors = 16
  popupExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-menu"
  stateWorker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state"
  runner = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-run"

type
  Rectangle {.bycopy.} = object
    x, y, width, height: cint
  SourceFn = proc(data: pointer): cint {.cdecl.}

proc gtkInit(argc, argv: pointer): cint {.importc: "gtk_init_check", dynlib: gtk.}
proc gtkMain() {.importc: "gtk_main", dynlib: gtk.}
proc gtkQuit() {.importc: "gtk_main_quit", dynlib: gtk.}
proc windowNew(kind: cint): pointer {.importc: "gtk_window_new", dynlib: gtk.}
proc decorated(window: pointer; value: cint) {.importc: "gtk_window_set_decorated", dynlib: gtk.}
proc setVisual(widget, visual: pointer) {.importc: "gtk_widget_set_visual", dynlib: gtk.}
proc style(widget: pointer): pointer {.importc: "gtk_widget_get_style_context", dynlib: gtk.}
proc addClass(context: pointer; name: cstring) {.importc: "gtk_style_context_add_class", dynlib: gtk.}
proc show(widget: pointer) {.importc: "gtk_widget_show_all", dynlib: gtk.}
proc destroy(widget: pointer) {.importc: "gtk_widget_destroy", dynlib: gtk.}
proc mapped(widget: pointer): cint {.importc: "gtk_widget_get_mapped", dynlib: gtk.}
proc width(widget: pointer): cint {.importc: "gtk_widget_get_allocated_width", dynlib: gtk.}
proc height(widget: pointer): cint {.importc: "gtk_widget_get_allocated_height", dynlib: gtk.}
proc addEvents(widget: pointer; events: cint) {.importc: "gtk_widget_add_events", dynlib: gtk.}
proc providerNew(): pointer {.importc: "gtk_css_provider_new", dynlib: gtk.}
proc loadCss(provider: pointer; data: cstring; length: int; error: ptr pointer): cint {.importc: "gtk_css_provider_load_from_data", dynlib: gtk.}
proc addProvider(screen, provider: pointer; priority: cuint) {.importc: "gtk_style_context_add_provider_for_screen", dynlib: gtk.}
proc displayDefault(): pointer {.importc: "gdk_display_get_default", dynlib: gdk.}
proc defaultScreen(display: pointer): pointer {.importc: "gdk_display_get_default_screen", dynlib: gdk.}
proc rgbaVisual(screen: pointer): pointer {.importc: "gdk_screen_get_rgba_visual", dynlib: gdk.}
proc monitorCount(display: pointer): cint {.importc: "gdk_display_get_n_monitors", dynlib: gdk.}
proc getMonitor(display: pointer; index: cint): pointer {.importc: "gdk_display_get_monitor", dynlib: gdk.}
proc layerSupported(): cint {.importc: "gtk_layer_is_supported", dynlib: layer.}
proc layerInit(window: pointer) {.importc: "gtk_layer_init_for_window", dynlib: layer.}
proc setNamespace(window: pointer; name: cstring) {.importc: "gtk_layer_set_namespace", dynlib: layer.}
proc setMonitor(window, monitor: pointer) {.importc: "gtk_layer_set_monitor", dynlib: layer.}
proc setLayer(window: pointer; value: cint) {.importc: "gtk_layer_set_layer", dynlib: layer.}
proc keyboardMode(window: pointer; value: cint) {.importc: "gtk_layer_set_keyboard_mode", dynlib: layer.}
proc exclusiveZone(window: pointer; value: cint) {.importc: "gtk_layer_set_exclusive_zone", dynlib: layer.}
proc anchor(window: pointer; edge, enabled: cint) {.importc: "gtk_layer_set_anchor", dynlib: layer.}
proc signalConnect(obj: pointer; name: cstring; cb, data, destroyData: pointer; flags: cint): culong {.importc: "g_signal_connect_data", dynlib: gobject.}
proc unref(obj: pointer) {.importc: "g_object_unref", dynlib: gobject.}
proc freeError(err: pointer) {.importc: "g_error_free", dynlib: glib.}
proc timeoutAdd(ms: cuint; cb: SourceFn; data: pointer): cuint {.importc: "g_timeout_add", dynlib: glib.}
proc signalAdd(signum: cint; cb: SourceFn; data: pointer): cuint {.importc: "g_unix_signal_add", dynlib: glib.}
proc sourceRemove(id: cuint): cint {.importc: "g_source_remove", dynlib: glib.}

type
  GSList = object
    data:pointer
    next:ptr GSList
  ChildFn = proc(pid:cint;status:cint;data:pointer) {.cdecl.}
proc builderNew():pointer {.importc: "gtk_builder_new", dynlib: gtk.}
proc builderAdd(builder:pointer;xml:cstring;length:int;error:ptr pointer):cuint {.importc: "gtk_builder_add_from_string", dynlib: gtk.}
proc builderObject(builder:pointer;name:cstring):pointer {.importc: "gtk_builder_get_object", dynlib: gtk.}
proc builderObjects(builder:pointer):ptr GSList {.importc: "gtk_builder_get_objects", dynlib: gtk.}
proc freeList(list:ptr GSList) {.importc: "g_slist_free", dynlib: glib.}
proc instanceIs(obj:pointer;kind:csize_t):cint {.importc: "g_type_check_instance_is_a", dynlib: gobject.}
proc menuType():csize_t {.importc: "gtk_menu_get_type", dynlib: gtk.}
proc itemType():csize_t {.importc: "gtk_menu_item_get_type", dynlib: gtk.}
proc separatorType():csize_t {.importc: "gtk_separator_menu_item_get_type", dynlib: gtk.}
proc imageType():csize_t {.importc: "gtk_image_get_type", dynlib: gtk.}
proc submenu(item:pointer):pointer {.importc: "gtk_menu_item_get_submenu", dynlib: gtk.}
proc buildableName(obj:pointer):cstring {.importc: "gtk_buildable_get_name", dynlib: gtk.}
proc themeDefault():pointer {.importc: "gtk_icon_theme_get_default", dynlib: gtk.}
proc loadIcon(theme:pointer;name:cstring;size,flags:cint;error:ptr pointer):pointer {.importc: "gtk_icon_theme_load_icon", dynlib: gtk.}
proc imagePixbuf(image,pixbuf:pointer) {.importc: "gtk_image_set_from_pixbuf", dynlib: gtk.}
proc hide(widget:pointer) {.importc: "gtk_widget_hide", dynlib: gtk.}
proc widgetWindow(widget:pointer):pointer {.importc: "gtk_widget_get_window", dynlib: gtk.}
proc popupAt(menu,window:pointer;rect:ptr Rectangle;ra,ma:cint;event:pointer) {.importc: "gtk_menu_popup_at_rect", dynlib: gtk.}
proc popdown(menu:pointer) {.importc: "gtk_menu_popdown", dynlib: gtk.}
proc eventWidget(event:pointer):pointer {.importc: "gtk_get_event_widget", dynlib: gtk.}
proc currentEvent():pointer {.importc: "gtk_get_current_event", dynlib: gtk.}
proc freeEvent(event:pointer) {.importc: "gdk_event_free", dynlib: gdk.}
proc eventType(event:pointer):cint {.importc: "gdk_event_get_event_type", dynlib: gdk.}
proc eventButton(event:pointer;button:ptr cuint):cint {.importc: "gdk_event_get_button", dynlib: gdk.}
proc eventCoords(event:pointer;x,y:ptr cdouble):cint {.importc: "gdk_event_get_coords", dynlib: gdk.}
proc eventKey(event:pointer;key:ptr cuint):cint {.importc: "gdk_event_get_keyval", dynlib: gdk.}
proc idleAdd(cb:SourceFn;data:pointer):cuint {.importc: "g_idle_add", dynlib: glib.}
proc childWatch(pid:cint;cb:ChildFn;data:pointer):cuint {.importc: "g_child_watch_add", dynlib: glib.}

{.emit: """
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static int popup_spawn(char *const argv[],int separate,pid_t *pid) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    if(posix_spawn_file_actions_init(&actions))return -1;
    int a=0,rc=-1;
    if(posix_spawnattr_init(&attrs))goto done;
    a=1;
    sigset_t empty,defaults;
    sigemptyset(&empty);sigemptyset(&defaults);
    const int signals[]={SIGCHLD,SIGTERM,SIGINT,SIGHUP,SIGPIPE};
    for(size_t i=0;i<sizeof(signals)/sizeof(signals[0]);i++)sigaddset(&defaults,signals[i]);
    if(posix_spawnattr_setsigmask(&attrs,&empty)||
       posix_spawnattr_setsigdefault(&attrs,&defaults)||
       posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF|
                                 (separate?POSIX_SPAWN_SETSID:0))||
       posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0)||
       posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0)||
       posix_spawn_file_actions_addclosefrom_np(&actions,3))goto done;
    rc=posix_spawn(pid,argv[0],&actions,&attrs,argv,environ);
done:
    if(a)posix_spawnattr_destroy(&attrs);
    posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int popup_success(int status){return WIFEXITED(status)&&WEXITSTATUS(status)==0;}
""".}
proc spawn(argv:cstringArray;separate:cint;pid:ptr Pid):cint {.importc:"popup_spawn",nodecl.}
proc success(status:cint):cint {.importc:"popup_success",nodecl.}

var
  windows:array[maxMonitors,pointer]
  count:int
  menu:pointer
  moduleName,invocation:string
  actions:seq[seq[string]]
  buttons:HashSet[cuint]
  opened,done,dispatching,markerCleared,loopRunning:bool
  status:int
  selected = -1
  cleanupPid,actionPid:Pid
  cleanupWatch,actionWatch,cleanupTimer,startupTimer,idleSource:cuint
  stopSources:array[2,cuint]

proc invalid() {.noreturn.}=raise newException(ValueError,"invalid Waybar popup contract")
proc finish(code:int) =
  if done:return
  done=true
  status=code
  if loopRunning:gtkQuit()
proc clearSource(id:var cuint) =
  if id!=0:
    discard sourceRemove(id)
    id=0
proc launch(args:seq[string];separate:bool;pid:var Pid):bool =
  let argv=allocCStringArray(args)
  defer:deallocCStringArray(argv)
  spawn(argv,(if separate: 1.cint else: 0.cint),addr pid)==0
proc actionDone(pid,code:cint;data:pointer) {.cdecl.} =
  actionWatch=0
  actionPid=0
  finish(if success(code)!=0:0 else:3)
proc dispatchAction() =
  if done or not markerCleared or not dispatching or actionPid>0:return
  if selected notin 0..<actions.len or not launch(actions[selected],true,actionPid):
    finish(3)
    return
  actionWatch=childWatch(cint(actionPid),actionDone,nil)
  if actionWatch==0:finish(3)
proc dismissed(data:pointer):cint {.cdecl.} =
  idleSource=0
  if not done and markerCleared and not dispatching and buttons.len==0:finish(0)
  0
proc settle() =
  if done:return
  if buttons.len==0:
    for i in 0..<count:
      if windows[i]!=nil:hide(windows[i])
  if markerCleared:
    if dispatching:dispatchAction()
    elif buttons.len==0 and idleSource==0:
      idleSource=idleAdd(dismissed,nil)
      if idleSource==0:finish(3)
proc cleanupDone(pid,code:cint;data:pointer) {.cdecl.} =
  cleanupWatch=0
  cleanupPid=0
  clearSource(cleanupTimer)
  if success(code)==0:
    finish(3)
    return
  markerCleared=true
  settle()
proc cleanupExpired(data:pointer):cint {.cdecl.} =
  cleanupTimer=0
  if cleanupPid>0:
    discard kill(cleanupPid,SIGKILL)
  finish(3)
  0
proc dismiss(widget,data:pointer) {.cdecl.} =
  if done:return
  let event=currentEvent()
  if event!=nil:
    var button:cuint
    if eventType(event)==4 and eventButton(event,addr button)!=0:buttons.incl(button)
    freeEvent(event)
  if not markerCleared and cleanupPid<=0:
    if not launch(@[stateWorker,"cleanup",moduleName,invocation],false,cleanupPid):
      finish(3)
      return
    cleanupWatch=childWatch(cint(cleanupPid),cleanupDone,nil)
    cleanupTimer=timeoutAdd(2000,cleanupExpired,nil)
    if cleanupWatch==0 or cleanupTimer==0:
      finish(3)
      return
  settle()
proc activate(item,data:pointer) {.cdecl.} =
  if done or dispatching:return
  selected=int(cast[uint](data))-1
  if selected notin 0..<actions.len:
    finish(3)
    return
  dispatching=true
  popdown(menu)
  dismiss(menu,nil)
proc pointerEntered(window,event,data:pointer):cint {.cdecl.} =
  if done or opened:return 0
  var x,y:cdouble
  if eventCoords(event,addr x,addr y)==0 or x<0 or y<0 or x>32768 or y>32768:return 0
  opened=true
  keyboardMode(window,1)
  var rect=Rectangle(x:cint(x),y:cint(y),width:1,height:1)
  show(menu)
  let anchorWindow=widgetWindow(window)
  if anchorWindow==nil:finish(3)
  else:popupAt(menu,anchorWindow,addr rect,1,1,event)
  0
proc outsidePress(window,event,data:pointer):cint {.cdecl.} =
  var button:cuint
  if eventButton(event,addr button)!=0:buttons.incl(button)
  1
proc outsideRelease(window,event,data:pointer):cint {.cdecl.} =
  var button:cuint
  if eventButton(event,addr button)!=0 and button in buttons:
    buttons.excl(button)
    if buttons.len==0:
      popdown(menu)
      dismiss(menu,nil)
      settle()
  1
proc menuPress(widget,event,data:pointer):cint {.cdecl.} =
  let target=eventWidget(event)
  for i in 0..<count:
    if target==windows[i]:return outsidePress(widget,event,data)
  if target==menu:
    var x,y:cdouble
    if eventCoords(event,addr x,addr y)!=0 and
       (x<0 or y<0 or x>=cdouble(width(menu)) or y>=cdouble(height(menu))):
      return outsidePress(widget,event,data)
  0
proc menuRelease(widget,event,data:pointer):cint {.cdecl.} =
  var button:cuint
  if eventButton(event,addr button)!=0 and button in buttons:return outsideRelease(widget,event,data)
  0
proc keyPressed(widget,event,data:pointer):cint {.cdecl.} =
  var key:cuint
  if eventKey(event,addr key)!=0 and key==0xff1b:
    popdown(menu)
    dismiss(menu,nil)
    return 1
  0
proc topologyChanged(display,monitor,data:pointer) {.cdecl.}=finish(0)
proc geometryChanged(monitor,spec,data:pointer) {.cdecl.}=finish(0)
proc simpleChanged(widget,data:pointer) {.cdecl.}=finish(0)
proc surfaceDestroyed(widget,data:pointer) {.cdecl.} =
  for i in 0..<count:
    if windows[i]==widget:windows[i]=nil
  finish(0)
proc displayClosed(display:pointer;error:cint;data:pointer) {.cdecl.}=finish(3)
proc stopSignal(data:pointer):cint {.cdecl.} =
  finish(0)
  1
proc startupExpired(data:pointer):cint {.cdecl.} =
  startupTimer=0
  if not done and not markerCleared and not dispatching and (not opened or mapped(menu)==0):
    finish(3)
  0
proc connect(obj:pointer;name:string;callback:pointer;data:pointer=nil) =
  if signalConnect(obj,name.cstring,callback,data,nil,0)==0:invalid()

proc validateCommand(args:seq[string]):bool =
  if args.len<2 or args.len>64 or args[0]!=runner:return false
  var separators = 0
  for arg in args:
    if arg == "--": inc separators
    if arg.len>512 or '\0' in arg or ';' in arg or "&&" in arg or '|' in arg:return false
  separators == 1


# The parser executes in the same fixed native ELF's one-shot child mode.
# Preflight the XML with GLib's streaming parser before the bounded Nim tree
# parser: no external entities, arbitrary processing instructions or deep trees.
{.emit: """
#include <glib.h>
#include <string.h>
struct popup_xml_bounds { unsigned depth, elements; };
static void popup_xml_start(GMarkupParseContext *ctx, const gchar *name,
                            const gchar **keys, const gchar **values,
                            gpointer data, GError **error) {
    struct popup_xml_bounds *bounds = data;
    if (++bounds->depth > 64 || ++bounds->elements > 4096)
        g_set_error_literal(error, G_MARKUP_ERROR, G_MARKUP_ERROR_INVALID_CONTENT,
                            "menu XML exceeds structural bounds");
}
static void popup_xml_end(GMarkupParseContext *ctx, const gchar *name,
                          gpointer data, GError **error) {
    struct popup_xml_bounds *bounds = data;
    if (!bounds->depth)
        g_set_error_literal(error, G_MARKUP_ERROR, G_MARKUP_ERROR_INVALID_CONTENT,
                            "unbalanced menu XML");
    else --bounds->depth;
}
static void popup_xml_special(GMarkupParseContext *ctx, const gchar *text,
                              gsize length, gpointer data, GError **error) {
    /* Only the authored XML declaration and ordinary comments are accepted. */
    if (!(length >= 6 && !memcmp(text, "<?xml ", 6)) &&
        !(length >= 4 && !memcmp(text, "<!--", 4)))
        g_set_error_literal(error, G_MARKUP_ERROR, G_MARKUP_ERROR_INVALID_CONTENT,
                            "unsupported menu XML declaration");
}
static int popup_xml_preflight(const char *data, size_t length) {
    if (!length || length > 524288 || memchr(data, 0, length) ||
        !g_utf8_validate(data, length, NULL)) return 0;
    struct popup_xml_bounds bounds = {0, 0};
    const GMarkupParser parser = {
        popup_xml_start, popup_xml_end, NULL, popup_xml_special, NULL
    };
    GMarkupParseContext *ctx = g_markup_parse_context_new(&parser, 0, &bounds, NULL);
    if (!ctx) return 0;
    GError *error = NULL;
    int valid = g_markup_parse_context_parse(ctx, data, length, &error) &&
                g_markup_parse_context_end_parse(ctx, &error) &&
                bounds.depth == 0 && bounds.elements > 0;
    if (error) g_error_free(error);
    g_markup_parse_context_free(ctx);
    return valid;
}
""".}
proc xmlPreflight(data: cstring; length: csize_t): cint
  {.importc: "popup_xml_preflight", nodecl.}
proc shellArgv(command: cstring; argc: ptr cint; argv: ptr cstringArray;
               error: pointer): cint {.importc: "g_shell_parse_argv", header: "<glib.h>".}
proc freeArgv(argv: cstringArray) {.importc: "g_strfreev", header: "<glib.h>".}

proc checkedText(path: string; uid: Uid; limit: int): string =
  if not dpRead(path, uid, limit, result, exact=0, forbidden=0o022) or
      '\0' in result or unicode.validateUtf8(result) != -1: invalid()

proc ownedDirectory(path: string; uid: Uid; privateMode = false; writableHome = false): bool =
  var info: Stat
  lstat(path.cstring, info) == 0 and S_ISDIR(info.st_mode) and info.st_uid == uid and
    (if privateMode: (info.st_mode and Mode(0o7777)) == Mode(0o700)
     elif writableHome: true
     else: (info.st_mode and Mode(0o022)) == Mode(0))

proc boundedModule(raw: string): JsonNode =
  if raw.len notin 1..262144 or '\0' in raw or unicode.validateUtf8(raw) != -1: invalid()
  var nesting = 0
  var quoted, escaped = false
  for ch in raw:
    if quoted:
      if escaped: escaped = false
      elif ch == '\\': escaped = true
      elif ch == '"': quoted = false
    elif ch == '"': quoted = true
    elif ch in {'{', '['}: inc nesting
    elif ch in {'}', ']'}: dec nesting
    if nesting notin 0..32: invalid()
  if nesting != 0 or quoted: invalid()
  parseJson(raw)

proc popupArguments(command: string): seq[string] =
  # Match the installer's literal callback grammar. GLib splits quotes;
  # no shell executes, and the final dispatch still enters the fixed runner.
  if command.len notin 1..512 or
      not dpRegex("\\A[A-Za-z0-9._+@%=:,/ ~'\"-]+\\z", command): invalid()
  var argc: cint
  var argv: cstringArray
  if shellArgv(command.cstring, addr argc, addr argv, nil) == 0: invalid()
  defer: freeArgv(argv)
  if argc notin 2..64: invalid()
  for i in 0..<int(argc): result.add($argv[i])
  if not validateCommand(result): invalid()

proc prepareIcons(node: XmlNode; icons: JsonNode) =
  if node.kind != xnElement: return
  if node.tag == "object" and node.attr("class") == "GtkImage":
    var properties = initHashSet[string]()
    var name = ""
    var pixels = 16
    var hasIcon = false
    var removeProperties: seq[int]
    for i in 0..<node.len:
      let child = node[i]
      if child.kind != xnElement or child.tag != "property": continue
      let key = child.attr("name")
      if key in properties: invalid()
      properties.incl(key)
      if key in ["gicon", "file", "pixbuf", "stock", "resource", "surface"]: invalid()
      if key == "icon-name":
        name = child.innerText()
        hasIcon = true
        removeProperties.add(i)
      elif key == "use-fallback": removeProperties.add(i)
      elif key == "pixel-size":
        pixels = parseInt(strutils.strip(child.innerText()))
    if hasIcon:
      let identity = node.attr("id")
      if identity.len notin 1..128 or pixels notin 1..512 or icons.len >= 64 or
          not dpRegex("\\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\\z", name): invalid()
      icons.add(%(@[%identity, %name, %pixels]))
      for i in countdown(removeProperties.high, 0): node.delete(removeProperties[i])
  for child in node: prepareIcons(child, icons)

proc prepareData(button, moduleText, menuText, stylesheet: string): JsonNode =
  if button notin ["notifications", "power", "wayscriber"] or
      stylesheet.len > 524288 or '\0' in stylesheet or
      unicode.validateUtf8(stylesheet) != -1: invalid()
  let data = boundedModule(moduleText)
  let key = "custom/" & button
  if data.kind != JObject or data.len != 1 or not data.hasKey(key): invalid()
  let item = data[key]
  if item.kind != JObject or not item.hasKey("menu-file") or
      item["menu-file"].kind != JString or
      item["menu-file"].getStr() != "~/.config/waybar/gtk/" & button & "-menu.xml" or
      not item.hasKey("menu-actions"): invalid()
  let mapping = item["menu-actions"]
  if mapping.kind != JObject or mapping.len notin 1..128: invalid()
  var prepared = newJObject()
  for identity, command in mapping:
    if not dpRegex("\\A[a-z][a-z0-9_]{0,63}\\z", identity) or command.kind != JString: invalid()
    prepared[identity] = %popupArguments(command.getStr())
  if xmlPreflight(menuText.cstring, csize_t(menuText.len)) == 0: invalid()
  var errors: seq[string]
  let tree = parseXml(newStringStream(menuText), "Waybar menu", errors)
  if errors.len != 0 or tree.isNil or tree.kind != xnElement or tree.tag != "interface": invalid()
  let icons = newJArray()
  prepareIcons(tree, icons)
  let xml = $tree
  if xml.len notin 1..524288: invalid()
  result = %*{"xml": xml, "icons": icons, "css": stylesheet, "actions": prepared}

proc prepareContract(button: string): JsonNode =
  let uid = getuid()
  if uid == 0 or geteuid() != uid or getEnv("LABWC_SESSION_OWNER") != "desktop": invalid()
  let runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
  let home = getEnv("HOME")
  if not home.isAbsolute() or '\0' in home or ".." in home.split('/') or
      not ownedDirectory(runtime, uid, privateMode=true) or
      not ownedDirectory(home, uid, writableHome=true): invalid()
  for leaf in [".config", ".config/waybar", ".config/waybar/modules",
               ".config/waybar/gtk", ".config/waybar/style"]:
    if not ownedDirectory(home / leaf, uid): invalid()
  if button notin ["notifications", "power", "wayscriber"]: invalid()
  let root = home / ".config/waybar"
  let moduleText = checkedText(root / "modules" / button, uid, 262144)
  let menuText = checkedText(root / "gtk" / (button & "-menu.xml"), uid, 524288)
  let stylesheet = checkedText(root / "style/gtk.css", uid, 524288)
  prepareData(button, moduleText, menuText, stylesheet)

proc css(screen:pointer;value:string;priority:cuint) =
  let provider=providerNew()
  if provider==nil:invalid()
  defer:unref(provider)
  var error:pointer
  if loadCss(provider,value.cstring,value.len,addr error)==0:
    if error!=nil:freeError(error)
    invalid()
  addProvider(screen,provider,priority)

proc surfaces(display,screen:pointer) =
  let n=int(monitorCount(display))
  let visual=rgbaVisual(screen)
  if n notin 1..maxMonitors or visual==nil or layerSupported()==0:invalid()
  css(screen,"window.waybar-popup-anchor {background:transparent;box-shadow:none;border:none;}",802)
  connect(display,"monitor-added",cast[pointer](topologyChanged))
  connect(display,"monitor-removed",cast[pointer](topologyChanged))
  connect(display,"closed",cast[pointer](displayClosed))
  for i in 0..<n:
    let monitor=getMonitor(display,cint(i))
    if monitor==nil:invalid()
    connect(monitor,"notify::geometry",cast[pointer](geometryChanged))
    connect(monitor,"notify::scale-factor",cast[pointer](geometryChanged))
    connect(monitor,"invalidate",cast[pointer](simpleChanged))
    let window=windowNew(0)
    if window==nil:invalid()
    windows[count]=window
    inc count
    decorated(window,0)
    setVisual(window,visual)
    addClass(style(window),"waybar-popup-anchor")
    layerInit(window)
    setNamespace(window,"waybar-popup")
    setMonitor(window,monitor)
    setLayer(window,3)
    keyboardMode(window,0)
    exclusiveZone(window,-1)
    for edge in 0..3:anchor(window,cint(edge),1)
    addEvents(window,(1 shl 12) or (1 shl 8) or (1 shl 9) or (1 shl 10))
    connect(window,"enter-notify-event",cast[pointer](pointerEntered))
    connect(window,"button-press-event",cast[pointer](outsidePress))
    connect(window,"button-release-event",cast[pointer](outsideRelease))
    connect(window,"key-press-event",cast[pointer](keyPressed))
    connect(window,"destroy",cast[pointer](surfaceDestroyed))
  for i in 0..<count:
    if not done:show(windows[i])
  startupTimer=timeoutAdd(2000,startupExpired,nil)
  if startupTimer==0:invalid()

proc strings(node:JsonNode):seq[string] =
  if node.kind!=JArray:invalid()
  for item in node:
    if item.kind!=JString:invalid()
    result.add(item.getStr())
proc configure(builder:pointer;contract:JsonNode) =
  let xml=contract["xml"].getStr()
  if xml.len notin 1..524288 or '\0' in xml:invalid()
  var error:pointer
  if builderAdd(builder,xml.cstring,xml.len,addr error)==0:
    if error!=nil:freeError(error)
    invalid()
  menu=builderObject(builder,"menu")
  if menu==nil or instanceIs(menu,menuType())==0:invalid()
  let mapping=contract["actions"]
  if mapping.kind!=JObject or mapping.len notin 1..128:invalid()
  let objects=builderObjects(builder)
  defer:freeList(objects)
  var current=objects
  var seen=initHashSet[string]()
  while current!=nil:
    let obj=current.data
    if instanceIs(obj,itemType())!=0 and instanceIs(obj,separatorType())==0 and submenu(obj)==nil:
      let name=buildableName(obj)
      if name==nil:invalid()
      let identity= $name
      if identity in seen or not mapping.hasKey(identity):invalid()
      let args=strings(mapping[identity])
      if not validateCommand(args):invalid()
      seen.incl(identity)
      actions.add(args)
      connect(obj,"activate",cast[pointer](activate),cast[pointer](uint(actions.len)))
    current=current.next
  if seen.len!=mapping.len:invalid()
  let icons=contract["icons"]
  if icons.kind!=JArray or icons.len>64:invalid()
  if icons.len>0:
    let theme=themeDefault()
    if theme==nil:invalid()
    let fallback=loadIcon(theme,"image-missing",16,16,addr error)
    if fallback==nil:
      if error!=nil:freeError(error)
      invalid()
    defer:unref(fallback)
    for icon in icons:
      if icon.kind!=JArray or icon.len!=3 or icon[0].kind!=JString or icon[1].kind!=JString or icon[2].kind!=JInt:invalid()
      let identity=icon[0].getStr()
      let name=icon[1].getStr()
      let pixels=icon[2].getInt()
      if identity.len==0 or pixels notin 1..512 or not dpRegex("\\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\\z",name):invalid()
      let obj=builderObject(builder,identity.cstring)
      if obj==nil or instanceIs(obj,imageType())==0:invalid()
      error=nil
      let image=loadIcon(theme,name.cstring,cint(pixels),16,addr error)
      if image==nil:
        if error!=nil:freeError(error)
        imagePixbuf(obj,fallback)
      else:
        imagePixbuf(obj,image)
        unref(image)
    connect(theme,"changed",cast[pointer](simpleChanged))
  for name in ["deactivate","selection-done","hide","destroy"]:
    connect(menu,name,cast[pointer](dismiss))
  connect(menu,"button-press-event",cast[pointer](menuPress))
  connect(menu,"button-release-event",cast[pointer](menuRelease))
  connect(menu,"key-press-event",cast[pointer](keyPressed))

proc selfTest():int =
  if not validateCommand(@[runner,"--","/usr/bin/true"]):return 1
  for args in [@["/bin/sh","--","true"],@[runner,"--","--"],@[runner,"--","x;y"]]:
    if validateCommand(args):return 1
  # Exercise the actual production parser without a session, GTK or files.
  let command = runner & " -- /usr/bin/true"
  let moduleText = $(%*{"custom/power": {"menu-file": "~/.config/waybar/gtk/power-menu.xml",
                                        "menu-actions": {"power_lock": command}}})
  let image = "<object class=\"GtkImage\" id=\"fixture\"><property name=\"icon-name\">image-missing</property><property name=\"pixel-size\">16</property><property name=\"use-fallback\">True</property></object>"
  let xml = "<?xml version='1.0' encoding='utf-8'?><interface>" & image & "</interface>"
  let prepared = prepareData("power", moduleText, xml, "window {}")
  if prepared["icons"].len != 1 or prepared["icons"][0][1].getStr() != "image-missing" or
      prepared["icons"][0][2].getInt() != 16 or "icon-name" in prepared["xml"].getStr() or
      "use-fallback" in prepared["xml"].getStr() or
      prepared["actions"]["power_lock"][0].getStr() != runner:return 1
  for invalidXml in ["<!DOCTYPE interface><interface/>",
                     "<interface>" & repeat("<object>", 65) & repeat("</object>", 65) & "</interface>",
                     "<interface>" & image.replace("icon-name", "file") & "</interface>"]:
    var rejected = false
    try: discard prepareData("power", moduleText, invalidXml, "")
    except CatchableError: rejected = true
    if not rejected:return 1
  for invalidCommand in [runner & " -- /usr/bin/true; id", runner & " -- --", "/bin/sh -- true"]:
    var rejected = false
    try: discard popupArguments(invalidCommand)
    except CatchableError: rejected = true
    if not rejected:return 1
  0
proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if args.len==2 and args[0]=="--prepare":
    echo $prepareContract(args[1])
    return 0
  if args.len!=1 or args[0] notin ["notifications","power","wayscriber"]:return 3
  moduleName=args[0]
  invocation=getEnv("LABWC_WAYBAR_ACTION_ID")
  if not dpRegex("\\A[0-9a-f]{32}\\z",invocation) or not dpExecutable(popupExe):return 3
  let prepared=dpRun(@[popupExe,"--prepare",moduleName],timeout=5000,limit=8*1024*1024)
  if prepared.status!=0 or not dpRelease():return 3
  let contract=parseJson(prepared.output)
  if contract.kind!=JObject or contract.len!=4:return 3
  let stylesheet=contract["css"].getStr()
  if stylesheet.len>524288 or '\0' in stylesheet:return 3
  if gtkInit(nil,nil)==0:return 3
  let display=displayDefault()
  if display==nil:return 3
  let screen=defaultScreen(display)
  if screen==nil:return 3
  let builder=builderNew()
  if builder==nil:return 3
  defer:
    done=true
    for i in 0..<count:
      if windows[i]!=nil:destroy(windows[i])
    clearSource(startupTimer)
    clearSource(cleanupTimer)
    clearSource(idleSource)
    for id in stopSources:
      if id!=0:discard sourceRemove(id)
    # The transient service owns any in-flight action and ExecStopPost is the
    # fallback marker cleanup. Never reissue a dispatch after uncertain exit.
    if cleanupPid>0:discard kill(cleanupPid,SIGKILL)
    unref(builder)
  css(screen,stylesheet,801)
  configure(builder,contract)
  stopSources[0]=signalAdd(SIGTERM,stopSignal,nil)
  stopSources[1]=signalAdd(SIGINT,stopSignal,nil)
  if stopSources[0]==0 or stopSources[1]==0:return 3
  surfaces(display,screen)
  if not done:
    loopRunning=true
    gtkMain()
    loopRunning=false
  status
try:quit(main())
except CatchableError:
  stderr.writeLine("labwc-waybar-menu: stage=popup native contract failed")
  quit(3)
