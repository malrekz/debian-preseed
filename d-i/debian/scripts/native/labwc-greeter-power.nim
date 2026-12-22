# Native greeter power presentation. Authorization and the power transaction
# remain with the fixed polkit helper and its independently owned system unit.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native greeter power target".}
import std/[os, posix]

const
  gtk = "libgtk-3.so.0"
  layer = "libgtk-layer-shell.so.0"
  glib = "libglib-2.0.so.0"
  gobject = "libgobject-2.0.so.0"
  helper = "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__/greetd-power-action"
  cssPath = "__INSTALLER_PATH_DIR_ETC__/greetd/gtkgreet-power.css"
  confirmationUs = 5_000_000'i64

type
  SourceFn = proc(data: pointer): cint {.cdecl, raises: [].}
  WatchFn = proc(pid, status: cint; data: pointer) {.cdecl, raises: [].}
  Action = enum noAction, reboot, poweroff
  PowerState = object
    pending: Action
    deadline: int64
    running: bool
  ClickResult = enum ignoreClick, confirmClick, dispatchClick

proc gtkInit(argc, argv: pointer): cint {.importc: "gtk_init_check", dynlib: gtk.}
proc gtkMain() {.importc: "gtk_main", dynlib: gtk.}
proc gtkQuit() {.importc: "gtk_main_quit", dynlib: gtk.}
proc windowNew(kind: cint): pointer {.importc: "gtk_window_new", dynlib: gtk.}
proc name(widget: pointer; value: cstring) {.importc: "gtk_widget_set_name", dynlib: gtk.}
proc decorated(window: pointer; value: cint) {.importc: "gtk_window_set_decorated", dynlib: gtk.}
proc resizable(window: pointer; value: cint) {.importc: "gtk_window_set_resizable", dynlib: gtk.}
proc acceptFocus(window: pointer; value: cint) {.importc: "gtk_window_set_accept_focus", dynlib: gtk.}
proc boxNew(orientation, spacing: cint): pointer {.importc: "gtk_box_new", dynlib: gtk.}
proc add(container, child: pointer) {.importc: "gtk_container_add", dynlib: gtk.}
proc pack(box, child: pointer; expand, fill: cint; padding: cuint) {.importc: "gtk_box_pack_start", dynlib: gtk.}
proc buttonNew(value: cstring): pointer {.importc: "gtk_button_new_with_label", dynlib: gtk.}
proc buttonLabel(widget: pointer; value: cstring) {.importc: "gtk_button_set_label", dynlib: gtk.}
proc sensitive(widget: pointer; value: cint) {.importc: "gtk_widget_set_sensitive", dynlib: gtk.}
proc tooltip(widget: pointer; value: cstring) {.importc: "gtk_widget_set_tooltip_text", dynlib: gtk.}
proc style(widget: pointer): pointer {.importc: "gtk_widget_get_style_context", dynlib: gtk.}
proc addClass(context: pointer; value: cstring) {.importc: "gtk_style_context_add_class", dynlib: gtk.}
proc removeClass(context: pointer; value: cstring) {.importc: "gtk_style_context_remove_class", dynlib: gtk.}
proc providerNew(): pointer {.importc: "gtk_css_provider_new", dynlib: gtk.}
proc loadCss(provider: pointer; path: cstring; error: ptr pointer): cint {.importc: "gtk_css_provider_load_from_path", dynlib: gtk.}
proc addProvider(screen, provider: pointer; priority: cuint) {.importc: "gtk_style_context_add_provider_for_screen", dynlib: gtk.}
proc screen(widget: pointer): pointer {.importc: "gtk_widget_get_screen", dynlib: gtk.}
proc show(widget: pointer) {.importc: "gtk_widget_show_all", dynlib: gtk.}
proc destroy(widget: pointer) {.importc: "gtk_widget_destroy", dynlib: gtk.}
proc layerSupported(): cint {.importc: "gtk_layer_is_supported", dynlib: layer.}
proc layerInit(window: pointer) {.importc: "gtk_layer_init_for_window", dynlib: layer.}
proc setLayer(window: pointer; value: cint) {.importc: "gtk_layer_set_layer", dynlib: layer.}
proc anchor(window: pointer; edge, enabled: cint) {.importc: "gtk_layer_set_anchor", dynlib: layer.}
proc margin(window: pointer; edge, size: cint) {.importc: "gtk_layer_set_margin", dynlib: layer.}
proc signalConnect(obj: pointer; name: cstring; cb, data, destroyData: pointer; flags: cint): culong {.importc: "g_signal_connect_data", dynlib: gobject.}
proc unref(obj: pointer) {.importc: "g_object_unref", dynlib: gobject.}
proc freeError(err: pointer) {.importc: "g_error_free", dynlib: glib.}
proc sourceRemove(id: cuint): cint {.importc: "g_source_remove", dynlib: glib.}
proc timerAdd(interval: cuint; callback: SourceFn; data: pointer): cuint {.importc: "g_timeout_add", dynlib: glib.}
proc childWatch(pid: cint; callback: WatchFn; data: pointer): cuint {.importc: "g_child_watch_add", dynlib: glib.}
proc closePid(pid: cint) {.importc: "g_spawn_close_pid", dynlib: glib.}
proc monotonicUs(): int64 {.importc: "g_get_monotonic_time", dynlib: glib.}

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static int power_init(const char *helper) {
    struct stat s;
    if (getuid() == 0 || getuid() != geteuid() ||
        lstat(helper, &s) || !S_ISREG(s.st_mode) || s.st_uid ||
        (s.st_mode & 0022) || access(helper, X_OK)) return -1;
    return close_range(3, ~0U, 0);
}
/* GTK/GLib may own threads and descriptors. posix_spawn avoids running
 * application code after fork; only the fixed helper receives the request.
 * Its stderr is intentionally inherited, stdin/stdout are /dev/null. */
static int power_spawn(const char *helper, const char *action, pid_t *pid) {
    char *argv[]={(char *)helper,(char *)action,NULL};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a=0,b=0,rc;
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    a=1;
    if ((rc=posix_spawnattr_init(&attrs))) goto done;
    b=1;
    sigset_t empty, defaults;
    sigemptyset(&empty); sigemptyset(&defaults);
    sigaddset(&defaults,SIGTERM); sigaddset(&defaults,SIGHUP);
    sigaddset(&defaults,SIGINT); sigaddset(&defaults,SIGPIPE);
    sigaddset(&defaults,SIGCHLD);
    if ((rc=posix_spawnattr_setsigmask(&attrs,&empty)) ||
        (rc=posix_spawnattr_setsigdefault(&attrs,&defaults)) ||
        (rc=posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSID |
             POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0)) ||
        (rc=posix_spawn_file_actions_addclosefrom_np(&actions,3))) goto done;
    rc=posix_spawn(pid,helper,&actions,&attrs,argv,environ);
done:
    if (b) posix_spawnattr_destroy(&attrs);
    if (a) posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int power_status(int status) {
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128+WTERMSIG(status) : 1;
}
""".}
proc initialize(path: cstring): cint {.importc: "power_init", nodecl.}
proc spawn(path, action: cstring; pid: ptr cint): cint {.importc: "power_spawn", nodecl.}
proc exitStatus(status: cint): cint {.importc: "power_status", nodecl.}

proc reset(s: var PowerState) =
  s = PowerState()

proc click(s: var PowerState, action: Action, now: int64): ClickResult =
  if s.running or action == noAction: return ignoreClick
  if s.pending != action or now >= s.deadline:
    s.pending = action
    s.deadline = now + confirmationUs
    return confirmClick
  s.running = true
  s.deadline = 0
  dispatchClick

proc expire(s: var PowerState, now: int64): bool =
  if not s.running and s.pending != noAction and now >= s.deadline:
    s.reset()
    return true

var state: PowerState
var buttons: array[Action, pointer]
var confirmation, watch: cuint
var ownedPid: cint
var window: pointer

proc label(action: Action): cstring =
  if action == reboot: "Reboot" else: "Shutdown"

proc cancelTimer() =
  if confirmation != 0:
    discard sourceRemove(confirmation)
    confirmation = 0

proc clearButtons() =
  for action in [reboot,poweroff]:
    buttonLabel(buttons[action],label(action))
    sensitive(buttons[action],1)
    tooltip(buttons[action],nil)
    removeClass(style(buttons[action]),"confirm")

proc reportFailure(action: Action, stage: string, status: cint) =
  state.reset()
  clearButtons()
  buttonLabel(buttons[action], if action == reboot: "Reboot failed".cstring else: "Shutdown failed".cstring)
  tooltip(buttons[action],"The power request failed. Ask an administrator to check the greeter power log.")
  try:
    stderr.writeLine("event=greeter_power_request action=", $action,
                     " status=failed stage=",stage," status_code=",status)
  except IOError: discard

proc expired(data: pointer): cint {.cdecl, raises: [].} =
  if state.expire(monotonicUs()):
    confirmation = 0
    clearButtons()
    return 0
  if state.running or state.pending == noAction:
    confirmation = 0
    return 0
  # The exact monotonic deadline is authoritative even if a callback
  # arrives early or GTK has been busy. This source is never a child poll.
  1

proc childDone(pid, status: cint; data: pointer) {.cdecl, raises: [].} =
  if pid != ownedPid or not state.running: return
  watch = 0
  ownedPid = 0
  closePid(pid)
  let action = state.pending
  let code = exitStatus(status)
  if code != 0:
    reportFailure(action,"helper",code)
  else:
    state.reset()
    clearButtons()

proc request(button, data: pointer) {.cdecl, raises: [].} =
  let action = case cast[uint](data)
    of uint(ord(reboot)): reboot
    of uint(ord(poweroff)): poweroff
    else: return
  case state.click(action,monotonicUs())
  of ignoreClick: discard
  of confirmClick:
    cancelTimer()
    clearButtons()
    buttonLabel(button, if action == reboot: "Confirm reboot".cstring else: "Confirm shutdown".cstring)
    addClass(style(button),"confirm")
    confirmation = timerAdd(5000,expired,nil)
    if confirmation == 0:
      state.reset()
      clearButtons()
  of dispatchClick:
    cancelTimer()
    for current in [reboot,poweroff]: sensitive(buttons[current],0)
    buttonLabel(button, if action == reboot: "Reboot queued".cstring else: "Shutdown queued".cstring)
    var pid: cint
    let rc = spawn(helper.cstring,($action).cstring,addr pid)
    if rc != 0:
      reportFailure(action,"spawn",rc)
      return
    ownedPid = pid
    watch = childWatch(pid,childDone,nil)
    if watch == 0:
      # Outcome unknown. Disable further dispatch; the fixed helper/systemd
      # owns the submitted transaction. Never cancel it or retry implicitly.
      try:
        stderr.writeLine("event=greeter_power_request status=unknown stage=child-watch")
      except IOError: discard

proc closed(widget, data: pointer) {.cdecl, raises: [].} =
  window = nil
  cancelTimer()
  # A submitted system power request is independent of greeter presentation.
  # Do not signal a helper that may have transitioned to privileged execution.
  if watch != 0:
    discard sourceRemove(watch)
    watch = 0
    closePid(ownedPid)
    ownedPid = 0
  gtkQuit()

proc selfTest(): int =
  var s: PowerState
  if s.click(reboot,100) != confirmClick: return 1
  if s.click(poweroff,200) != confirmClick: return 1
  if s.click(poweroff,200+confirmationUs) != confirmClick: return 1
  if s.click(poweroff,201+confirmationUs) != dispatchClick: return 1
  if s.click(reboot,202+confirmationUs) != ignoreClick or s.expire(high(int64)): return 1
  s.reset()
  if s.click(reboot,100) != confirmClick or s.expire(101): return 1
  if not s.expire(100+confirmationUs) or s.pending != noAction: return 1
  if s.click(reboot,200+confirmationUs) != confirmClick: return 1
  0

proc main(): int =
  if commandLineParams() == @["--installer-self-test"]: return selfTest()
  if paramCount() != 0 or initialize(helper.cstring) != 0: return 2
  if gtkInit(nil,nil) == 0 or layerSupported() == 0: return 1
  window = windowNew(0)
  if window == nil: return 1
  name(window,"greeter-power")
  decorated(window,0)
  resizable(window,0)
  acceptFocus(window,0)
  layerInit(window)
  setLayer(window,3)
  for edge in [1.cint,3.cint]:
    anchor(window,edge,1)
    margin(window,edge,32)
  let panel = boxNew(0,10)
  name(panel,"greeter-power-box")
  add(window,panel)
  for action in [reboot,poweroff]:
    let button = buttonNew(label(action))
    buttons[action] = button
    addClass(style(button),"greeter-power-button")
    addClass(style(button), if action == reboot: "reboot".cstring else: "shutdown".cstring)
    discard signalConnect(button,"clicked",cast[pointer](request),
                          cast[pointer](uint(ord(action))),nil,0)
    pack(panel,button,0,0,0)
  let provider = providerNew()
  var error: pointer
  if loadCss(provider,cssPath.cstring,addr error) == 0:
    if error != nil: freeError(error)
    unref(provider)
    destroy(window)
    stderr.writeLine("labwc-greeter-power: CSS unavailable")
    return 1
  addProvider(screen(window),provider,600)
  unref(provider)
  discard signalConnect(window,"destroy",cast[pointer](closed),nil,nil,0)
  show(window)
  gtkMain()
  0

quit(main())
