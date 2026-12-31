## Fixed native transient-service dispatcher for registered named applications.
## The parent supplies its validated environment and registered unit identity.
## No arbitrary service command, executable override, shell or fork.
import std/[algorithm, json, os, strutils, tables]
from std/unicode import runes
from std/sequtils import count
import native_app_capabilities, native_app_plan, native_app_registry, native_app_preferences
import native_session_account, native_process, native_session_discovery
import native_gpu_selection, native_trusted_paths, native_help_contract, native_diagnostic_records
import native_generic_arguments
when defined(webappEnabled):
  import native_webapp_preferences, native_webapp_registry

const
  discoveryExecutable = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover"
  captureExecutable = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/chatgpt"
  managerExecutable = "__INSTALLER_PATH_DIR_USR__/bin/systemd-run"
  ownerAnchor = "__INSTALLER_PATH_DIR_USR__"
  managedEntry = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  chatgptEntry = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-chatgpt-session"
  logger = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/rsyslog-app-run"
  dispatcher = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch"
  helpWrapper = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help"
  helpExecutable = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk"
  helpRoot = "__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/labwc-help"
  payloadGate = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  gpuRoots* = GpuRoots(dev: "__INSTALLER_PATH_DIR_DEV__", sys: "__INSTALLER_PATH_DIR_SYS__",
    procfs: "__INSTALLER_PATH_DIR_PROC__", egl: "__INSTALLER_PATH_DIR_USR_SHARE__/glvnd/egl_vendor.d",
    vulkanIcd: "__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d")
  nativeMarker = "LABWC_NATIVE_APP_SESSION_UNIT"
  compatibilityMarker = "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT"
  bitwardenMarker = "LABWC_MANAGED_APP_SESSION_UNIT"
  menuMarker = "LABWC_MENU_ACTION_WAIT"
  commonNames = ["PATH","LANG","LC_ALL","TZ","HOME","USER","LOGNAME","XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS","SYSTEMD_COLORS","LABWC_SESSION_OWNER","WAYLAND_DISPLAY",
    "XDG_ACTIVATION_TOKEN","LABWC_SESSION_APP"]
  diagnosticNames* = ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID",
    "LABWC_DEBUG_EXECUTABLE","GTK_DEBUG","G_MESSAGES_DEBUG","GDK_DEBUG","GSK_DEBUG",
    "QT_DEBUG_PLUGINS","QT_LOGGING_RULES","QML_IMPORT_TRACE","QSG_INFO",
    "ELECTRON_ENABLE_LOGGING","ELECTRON_ENABLE_STACK_DUMPING","WAYLAND_DEBUG",
    "LIBGL_DEBUG","MESA_DEBUG","EGL_LOG_LEVEL","__NV_GBM_TRACE_ENABLED","VK_LOADER_DEBUG"]
  forbiddenNames = ["BASH_ENV","DESKTOP_STARTUP_ID","DISPLAY","ENV","LD_AUDIT","LD_DEBUG",
    "LD_PRELOAD","PYTHONHOME","PYTHONINSPECT","PYTHONPATH","PYTHONSTARTUP","SESSION_MANAGER",
    "WINDOWID","WLR_XWAYLAND","XAUTHORITY","XWAYLAND","XWAYLAND_FORCE_SCALE",
    "XWAYLAND_NO_GLAMOR","XWAYLAND_PATH","XWAYLAND_RESTART_DELAY","_XWAYLAND_GLOBAL_OUTPUT_SCALE",
    "DBUS_SYSTEM_BUS_ADDRESS","GCONV_PATH","GLIBC_TUNABLES"]
  # The manager starts the capture ELF before native reentry constructs its
  # final environment. Remove known inherited loader/module injection fields
  # at the unit boundary as well as excluding diagnostic-only capture.
  helpManagerUnset = ["LD_LIBRARY_PATH","LD_PROFILE","LD_ORIGIN_PATH",
    "GTK_PATH","GTK_MODULES","GIO_EXTRA_MODULES","GIO_MODULE_DIR",
    "GDK_PIXBUF_MODULE_FILE","GDK_PIXBUF_MODULEDIR","GSETTINGS_SCHEMA_DIR",
    "LABWC_PAYLOAD_LD_PRELOAD","LABWC_PAYLOAD_LD_LIBRARY_PATH"]
  launchModes = ["auto","launch","intel","nvidia","pure-privacy","temporary"]
  preferencesRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  tomatUnit = "labwc-tomat-break-overlay.service"

{.emit: """
#include <gio/gio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
/* Bound NSS/filesystem admission, never the application's --wait lifetime. */
static int dispatch_arm(void) {
    struct sigaction action = {0};
    sigset_t mask;
    action.sa_handler = SIG_DFL;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM,&action,NULL) ||
        sigemptyset(&mask) || sigaddset(&mask,SIGALRM) ||
        sigprocmask(SIG_UNBLOCK,&mask,NULL)) return -1;
    alarm(6);
    return 0;
}
static void dispatch_disarm(void) { alarm(0); }
static int dispatch_random(char out[32]) {
    unsigned char bytes[16];
    size_t used=0;
    while(used<sizeof bytes) {
        ssize_t got=getrandom(bytes+used,sizeof bytes-used,GRND_NONBLOCK);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)return -1;
        used+=(size_t)got;
    }
    const char hex[]="0123456789abcdef";
    for(size_t i=0;i<sizeof bytes;i++) {
        out[i*2]=hex[bytes[i]>>4];out[i*2+1]=hex[bytes[i]&15];
    }
    return 0;
}
static int dispatch_release_member(const char *path,unsigned mode) {
    struct stat s;
    /* The wrapper is metadata-only in reentry. Do not require or grant
     * execute authority for it; the final fixed gate/ELF exec is independent. */
    return !lstat(path,&s)&&S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&
           s.st_nlink==1&&s.st_size>0&&(s.st_mode&07777)==mode&&
           !access(path,R_OK);
}
/* Metadata only: do not open arbitrary application executables here.
 * Following a packaged symlink is safe for observation; the normal payload
 * gate independently admits its exact compiled executable at reentry. */
static int dispatch_installed(const char *path,int executable) {
    struct stat s;
    return !stat(path,&s)&&S_ISREG(s.st_mode)&&s.st_uid==0&&
           !(s.st_mode&0022)&&s.st_size>0&&(!executable||(s.st_mode&0111));
}
static int dispatch_trusted_manager(const char *anchor,const char *path) {
    struct stat root,file;
    return !lstat(anchor,&root)&&S_ISDIR(root.st_mode)&&!(root.st_mode&0022)&&
           !lstat(path,&file)&&S_ISREG(file.st_mode)&&file.st_uid==root.st_uid&&
           !(file.st_mode&0022)&&!access(path,X_OK);
}
/* The helper has an independent deadline and its existing read-only
 * AppArmor transition. No shell, search path, inherited module variables or
 * user-controlled executable. The trusted helper has bounded fixed output. */
static int dispatch_discover(const char *path,const char *op,const char *a,
                             const char *b,char *out,size_t cap) {
    gchar *argv[]={(gchar *)path,(gchar *)op,(gchar *)a,(gchar *)b,NULL};
    gchar *env[]={"LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC",NULL};
    gchar *data=NULL; gint status=0; int result=-1;
    if(g_spawn_sync(NULL,argv,env,G_SPAWN_STDERR_TO_DEV_NULL,NULL,NULL,
                    &data,NULL,&status,NULL) &&
       g_spawn_check_wait_status(status,NULL) && data) {
        size_t n=strnlen(data,cap);
        if(n>0 && n<cap) {memcpy(out,data,n);result=(int)n;}
    }
    g_free(data);return result;
}
""".}
proc discoverRaw(path,operation,first,second: cstring; output: pointer;
    capacity: csize_t): cint {.importc: "dispatch_discover", nodecl.}
proc installedRaw(path: cstring; executable: cint): cint {.importc: "dispatch_installed", nodecl.}
proc trustedManagerRaw(anchor,path: cstring): cint {.importc: "dispatch_trusted_manager", nodecl.}
proc armDispatchRaw(): cint {.importc: "dispatch_arm", nodecl.}
proc disarmDispatchRaw() {.importc: "dispatch_disarm", nodecl.}
proc armDispatch*(): cint = armDispatchRaw()
proc disarmDispatch*() = disarmDispatchRaw()
proc randomRaw(output: pointer): cint {.importc: "dispatch_random", nodecl.}
proc releaseMemberRaw(path: cstring; mode: cuint): cint {.importc: "dispatch_release_member", nodecl.}

proc reject(reason = "managed session dispatch rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc validApp(app: string): bool =
  if app.len notin 1..64 or app[0] notin {'a'..'z'}: return false
  for ch in app:
    if ch notin {'a'..'z','0'..'9','-'}: return false
  true

proc validEnvironmentName*(name: string): bool =
  if name.len notin 1..1024 or name[0] notin {'a'..'z','A'..'Z','_'}: return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_'}: return false
  true

proc unitPrefix(app: string): string =
  if app == "bitwarden": return "labwc-bitwarden-"
  "labwc-native-" & app & "-"

proc validUnit(app,unit: string): bool =
  let prefix = unitPrefix(app)
  if unit.len != prefix.len+32+8 or not unit.startsWith(prefix) or
      not unit.endsWith(".service"): return false
  for ch in unit[prefix.len..<prefix.len+32]:
    if ch notin {'0'..'9','a'..'f'}: return false
  true

proc validWorkingDirectory(path: string): bool =
  path.len in 1..4096 and path[0]=='/' and '\0' notin path

proc validTomatNonce(value: string): bool =
  if value.len != 32: return false
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}: return false
  true

func isDispatchMarker(name: string; includeNested = false): bool =
  name == nativeMarker or name == compatibilityMarker or
    name == bitwardenMarker or name == menuMarker or
    (includeNested and name == "LABWC_SESSION_NESTED")

func isLaunchModeBase(mode: string): bool =
  mode == "auto" or mode == "launch" or mode == "intel" or mode == "nvidia"

func isGenericKind(kind: string): bool =
  kind == "wayland" or kind == "electron"

func isWaybarButton(button: string): bool =
  button == "cpu" or button == "memory" or button == "storage"

func isDesktopAction(action: string): bool =
  case action
  of "Default", "Launch", "IntelAccelerated", "NvidiaAccelerated",
      "PurePrivacy", "TemporaryProfile", "ANOM": true
  else: false

func isWebAppMaintenanceOp(op: string): bool =
  case op
  of "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions": true
  else: false

func isRegisteredEntry(executable: string): bool =
  executable == managedEntry or
    executable == "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/chatgpt" or
    executable == "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-qbittorrent"

func isThunarExecutable(executable: string): bool =
  executable == "__INSTALLER_PATH_DIR_USR__/bin/thunar" or
    executable == "__INSTALLER_PATH_DIR_USR__/bin/Thunar"

proc buildSessionUnitArguments*(app,mode,unit,workingDirectory,runtime: string;
    names,extra: openArray[string]; waitRequested: bool;
    transient: TransientPreferences = TransientPreferences(); tomatNonce = "";
    policyRevision = ""): seq[string] =
  ## Pure service recipe. The installed dispatcher independently admits the
  ## generated application scope, environment identity and trusted manager.
  let bitwarden = app == "bitwarden"
  let chatgpt = app == "chatgpt"
  let isTomat = tomatNonce.len != 0
  if isTomat and (not validTomatNonce(tomatNonce) or waitRequested or
      unit != unitPrefix(app) & tomatNonce & ".service"): reject()
  if transient.cpuWeight notin 0..10000 or transient.ioWeight notin 0..10000 or
      transient.niceEncoded notin 0..20 or transient.timeoutStartSec notin 0..120 or
      transient.timeoutStopSec notin 0..20 or transient.tasksMax > 65535'u32 or
      (transient.memoryMaxBytes != 0 and
       (transient.memoryMaxBytes < minMemoryMaxBytes or
        transient.memoryMaxBytes > maxMemoryMaxBytes)) or
      transient.arguments.len > 64: reject("invalid transient resource limits or argument count")
  for argument in transient.arguments:
    if not validManagedArgument(argument): reject()
  var payload = transient.arguments
  payload.add(extra)
  if not validApp(app) or mode notin launchModes or
      not validUnit(app,unit) or not validWorkingDirectory(workingDirectory) or
      not validWorkingDirectory(runtime): reject()
  if app == "help" and (waitRequested or not validManagedRequest(mode,payload)): reject()
  if names.len > 256: reject()
  var sortedNames: seq[string]
  for name in names:
    if not validEnvironmentName(name) or name in sortedNames or
        isDispatchMarker(name) or
        (app == "help" and name notin commonNames): reject()
    sortedNames.add(name)
  sortedNames.sort()
  # A user manager may retain stale variables from an earlier activation.
  # Never inherit a foreign reentry marker or nested-session flag.
  var unset = @[menuMarker]
  unset.add([compatibilityMarker,"LABWC_SESSION_NESTED"])
  if not bitwarden: unset.add(bitwardenMarker)
  if bitwarden: unset.add(nativeMarker)
  var absent: seq[string]
  for fixedIndex in 0..<diagnosticNames.len:
    let name = diagnosticNames[fixedIndex]
    if name notin sortedNames: absent.add(name)
  absent.sort()
  unset.add(absent)
  if app == "help":
    for fixedIndex in 0..<forbiddenNames.len:
      let name = forbiddenNames[fixedIndex]
      if name notin unset: unset.add(name)
    unset.add(helpManagerUnset)
    if "XDG_ACTIVATION_TOKEN" notin sortedNames: unset.add("XDG_ACTIVATION_TOKEN")
  let identifier = "labwc-" & app
  let after =
    if app == "tutanota" or app == "bitwarden": "--property=After=labwc-session.target labwc-kwallet-portal.service"
    else: "--property=After=labwc-session.target"
  let partOf =
    if app == "tutanota" or app == "bitwarden": "--property=PartOf=labwc-session.target labwc-kwallet-portal.service"
    else: "--property=PartOf=labwc-session.target"
  let description =
    if isTomat: "Tomat break application " & tomatNonce & " " & app
    elif bitwarden: "Managed Bitwarden desktop client"
    else: "Managed " & app & " desktop client"
  result = @[managerExecutable,"--user","--quiet","--collect"]
  if isTomat: result.add("--no-block")
  if chatgpt and not isTomat:
    result.add(["--pipe","--wait"])
  else:
    if waitRequested: result.add("--wait")
    result.add(["--property=StandardInput=null","--property=StandardOutput=null",
      "--property=StandardError=null","--property=SyslogIdentifier=" & identifier])
  result.add(["--slice=app.slice","--service-type=exec","--expand-environment=no",
    "--description=" & description,"--unit=" & unit,
    after,"--property=Requisite=labwc-session.target" & (if isTomat: " " & tomatUnit else: "")])
  if app == "tutanota":
    let startSec = if transient.timeoutStartSec > 0: transient.timeoutStartSec else: 20
    result.add(["--property=Wants=labwc-kwallet-portal.service",
      "--property=ExecStartPre=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-check kwallet-ready",
      "--property=TimeoutStartSec=" & $startSec & "s"])
  elif bitwarden:
    let startSec = if transient.timeoutStartSec > 0: transient.timeoutStartSec else: 30
    result.add(["--property=Requires=labwc-kwallet-portal.service",
      "--property=ExecStartPre=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-check kwallet-ready",
      "--property=TimeoutStartSec=" & $startSec & "s"])
  elif transient.timeoutStartSec > 0:
    result.add("--property=TimeoutStartSec=" & $transient.timeoutStartSec & "s")
  result.add([partOf & (if isTomat: " " & tomatUnit else: ""),
    "--property=ConditionPathExists=!" & runtime & "/labwc-session-closing",
    "--property=ExitType=" & (if isTomat: "cgroup" else: "main")])
  if app == "microsoft-edge": result.add("--property=SuccessExitStatus=1")
  # Qt's torrent tray integration requires graceful SIGINT on service stop.
  if app == "qbittorrent": result.add("--property=KillSignal=SIGINT")
  result.add(["--property=UnsetEnvironment=" & unset.join(" "),
    "--property=KillMode=control-group","--property=TimeoutStopSec=" &
      $(if transient.timeoutStopSec == 0: 20 else: transient.timeoutStopSec) & "s",
    "--property=SendSIGKILL=yes","--property=Restart=no","--property=UMask=0077"])
  if transient.cpuWeight != 0: result.add("--property=CPUWeight=" & $transient.cpuWeight)
  if transient.ioWeight != 0:
    result.add("--property=IOWeight=" & $transient.ioWeight)
  if transient.niceEncoded != 0: result.add("--property=Nice=" & $(transient.niceEncoded - 1))
  if transient.memoryMaxBytes != 0: result.add("--property=MemoryMax=" & $transient.memoryMaxBytes)
  if transient.tasksMax != 0: result.add("--property=TasksMax=" & $transient.tasksMax)
  if app == "tor-browser":
    result.add(["--property=MemorySwapMax=0","--property=MemoryZSwapMax=0",
      "--property=LimitCORE=0","--property=CoredumpFilter=0x0"])
  result.add(["--working-directory=" & workingDirectory,"--setenv=LABWC_SESSION_APP=1"])
  if bitwarden:
    result.add("--setenv=" & bitwardenMarker & "=1")
  else:
    result.add("--setenv=" & nativeMarker & "=1")
  for name in sortedNames:
    if name != "LABWC_SESSION_APP": result.add("--setenv=" & name)
  result.add("--")
  if chatgpt:
    result.add([chatgptEntry,mode])
  elif app == "help":
    # Reentry owns the detached unit, logger and fixed native payload gate.
    result.add([logger,identifier,"--",dispatcher,"--help-reentry",mode,"--"])
  else:
    result.add([logger,identifier,"--",
      managedEntry,"--session-reentry","--application=" & app,"--mode=" & mode])
    if policyRevision.len > 0:
      if not validPolicyRevision(policyRevision): reject()
      result.add("--revision=" & policyRevision)
    result.add("--")
  for argument in payload:
    if '\0' in argument: reject()
    result.add(argument)

proc dispatchEnvironmentFields*(app: string; account: DesktopAccount;
                                source: Table[string,string]): Table[string,string] =
  ## Pure initial service environment construction. Identity comes from the
  ## kernel/NSS account, never the invoking process or user manager.
  if not validApp(app):reject("invalid managed application id")
  if source.len > 256: reject("too many environment entries")
  result = initTable[string,string]()
  var bytes = 0
  for name,value in source:
    if not validEnvironmentName(name) or '\0' in value or name.len+value.len+1 > 131071 or
        isDispatchMarker(name, includeNested = true):
      reject("invalid dispatch environment variable: " & name)
    bytes += name.len+value.len+2
    if bytes > 512*1024: reject("environment size limit exceeded")
    if inheritedNetworkProxy(name):
      continue
    if name in forbiddenNames or name.startsWith("LD_") or name.startsWith("BASH_FUNC_") or
        (name.startsWith("SYSTEMD_") and name != "SYSTEMD_COLORS"):
      if value.len > 0: reject("forbidden inherited environment variable: " & name)
      continue
    if name notin commonNames and name notin diagnosticNames:
      if app=="chatgpt":continue
      reject("unrecognized dispatch environment variable: " & name)
    if app == "help" and name in diagnosticNames: continue
    result[name] = value
  for (name,value) in [("HOME",account.home),("USER",account.name),("LOGNAME",account.name),
      ("XDG_RUNTIME_DIR",account.runtime)]:
    if result.hasKey(name) and result[name] != value: reject("mismatched account environment: " & name)
    result[name] = value
  if result.getOrDefault("LABWC_SESSION_APP","1") != "1": reject("invalid LABWC_SESSION_APP value")
  result["LABWC_SESSION_APP"] = "1"
  result["LABWC_SESSION_OWNER"] = "desktop"
  result["SYSTEMD_COLORS"] = "0"
  result["PATH"] = applicationPath
  for (name,value) in [("LANG","C.UTF-8"),("LC_ALL","C.UTF-8"),("TZ","UTC")]:
    result[name] = value
  var address = result.getOrDefault("DBUS_SESSION_BUS_ADDRESS").strip()
  let expected = account.runtime & "/bus"
  if address.len == 0:
    address = "unix:path=" & expected
  validateBusAddress(address,expected)
  result["DBUS_SESSION_BUS_ADDRESS"] = address
  let display = result.getOrDefault("WAYLAND_DISPLAY")
  if display == "bus" or not validRuntimeName(display): reject("invalid or missing WAYLAND_DISPLAY")
  let token = result.getOrDefault("XDG_ACTIVATION_TOKEN")
  if token.len > 4096: reject()
  for ch in token:
    if ord(ch)<32 or ord(ch)==127: reject()
  if result.len > 256: reject()
  bytes = 0
  for name,value in result:
    bytes += name.len+value.len+2
    if bytes > 512*1024: reject()

proc tomatPreferences(app: string; profile: AppProfile): ApplicationPreferences =
  result = applicationPreferences(ownerAnchor,preferencesRoot,app)
  let mode = admittedMode(result,profile,"auto")
  if result.display.windowId.len == 0: reject()
  if app == "help" and not validManagedRequest(mode,result.transient.arguments): reject()
  let executable = if mode == "pure-privacy": profile.privacyExecutable else: profile.executable
  let candidates = if mode == "pure-privacy": profile.privacyCandidates else: profile.candidates
  var installed = installedRaw(executable.cstring,1) != 0
  for candidate in candidates:
    if installedRaw(candidate.cstring,1) != 0: installed = true
  if not installed: reject()
  var desktopInstalled = false
  for desktop in desktopAliases(ownerAnchor,preferencesRoot,app):
    for root in ["__INSTALLER_PATH_DIR_USR_SHARE__/applications/",
                 "__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/applications/"]:
      if installedRaw((root & desktop).cstring,0) != 0: desktopInstalled = true
  if not desktopInstalled: reject()

proc runTomatPlan*(arguments: seq[string]) =
  if arguments.len != 2 or not validApp(arguments[1]): reject()
  if armDispatch() != 0: reject()
  let account = discoverDesktopAccount()
  requireTomatConfinement(account)
  assertSessionOpen(account)
  let app = arguments[1]
  let profile = profileFor(scopeManaged,app)
  let preferences = tomatPreferences(app,profile)
  stdout.writeLine(preferences.display.windowId)
  disarmDispatch()

proc dispatchDiagPolicy(preferences: ApplicationPreferences; label: string): DiagnosticPolicy =
  if preferences.diagnostics.enabled != gateTrue: return
  DiagnosticPolicy(
    enabled: true,
    recordEnvironment: preferences.diagnostics.recordEnvironment == gateTrue,
    recordGpu: preferences.diagnostics.recordGpu == gateTrue,
    recordLifecycle: preferences.diagnostics.recordLifecycle == gateTrue,
    maxBytes: preferences.diagnostics.maxBytes,
    retentionCount: preferences.diagnostics.retentionCount,
    label: label)

proc runSessionDispatch*(arguments: seq[string]; helpSubmission = false;
                         tomatSubmission = false; publicSubmission = false;
                         publicFields: Table[string,string] = default(Table[string,string])) {.noreturn.} =
  if arguments.len < 6 or arguments[0] != (if tomatSubmission: "--tomat-dispatch" else: "--dispatch") or
      (arguments[4] != "--wait" and arguments[4] != "--detach") or arguments[5] != "--": reject()
  let app = arguments[1]
  # Only registered ordinary native applications can reach submission;
  # profileFor below performs admission, not a vendor-name filter.
  # Only runHelpLaunch can set this internal flag after native admission.
  # Generic application dispatch never accepts the Help owner.
  if not tomatSubmission and (app == "help") != helpSubmission: reject()
  # Every externally selected named request must enter through the exact
  # previously authorized launcher. Generic and NNP child domains only
  # own the package-agnostic interface; the internal Help route is separate.
  if not helpSubmission and not tomatSubmission: requireNamedDispatchConfinement(app)
  if helpSubmission and (arguments[4] != "--detach" or
      not validManagedRequest(arguments[2],arguments[6..^1])): reject()
  let profile = profileFor(scopeManaged,app)
  if arguments[2] == "pure-privacy" and not profile.purePrivacy: reject()
  if armDispatch() != 0: reject()
  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  var nonce = ""
  var preferences: ApplicationPreferences
  if tomatSubmission:
    requireTomatConfinement(account)
    # The controller supplies only an admitted app, a generated unit and
    # its preflight window identity. It cannot provide arbitrary payload argv.
    if arguments.len != 7 or arguments[2] != "auto" or arguments[4] != "--detach" or
        not validUnit(app,arguments[3]): reject()
    let prefix = unitPrefix(app)
    nonce = arguments[3][prefix.len..<prefix.len+32]
    preferences = tomatPreferences(app,profile)
    if preferences.display.windowId != arguments[6]: reject()
  else:
    preferences = applicationPreferences(ownerAnchor,preferencesRoot,app)
  discard admittedMode(preferences,profile,arguments[2])
  var fields = initTable[string,string]()
  if publicSubmission:
    fields = publicFields
  else:
    for name,value in envPairs():
      if fields.hasKey(name): reject()
      fields[name] = value
  let prepared = dispatchEnvironmentFields(app,account,fields)
  discard runtimeSocket(account,"bus")
  discard runtimeSocket(account,prepared["WAYLAND_DISPLAY"])
  var environment,names: seq[string]
  for name,value in prepared:
    names.add(name)
    environment.add(name & "=" & value)
  var working=account.home
  if app!="help" and not tomatSubmission:
    try:
      let requested=getCurrentDir()
      if validWorkingDirectory(requested):working=requested
    except OSError:
      working=account.home
  let extra = if tomatSubmission: newSeq[string]() else: arguments[6..^1]
  let argv = buildSessionUnitArguments(app,arguments[2],arguments[3],working,
    account.runtime,names,extra,arguments[4] == "--wait",preferences.transient,nonce,
    preferences.policyRevision)
  if trustedManagerRaw(ownerAnchor.cstring,managerExecutable.cstring) == 0: reject()
  assertSessionOpen(account)
  if publicSubmission:
    recordServiceUnit(account.runtime,arguments[3],unitPrefix(app)[0..^2],prepared,
      dispatchDiagPolicy(preferences, app))
  disarmDispatch()
  unblockShutdown()
  execExplicit(argv,environment)

proc discoverPublic(operation,first: string; second = ""): string =
  if trustedManagerRaw(ownerAnchor.cstring,discoveryExecutable.cstring) == 0: reject()
  result = newString(if operation=="--resolve-desktop-launch": 4096 else: 256)
  let other = if second.len == 0: nil else: second.cstring
  let length = discoverRaw(discoveryExecutable.cstring,operation.cstring,first.cstring,
    other,addr result[0],csize_t(result.len))
  if length <= 0 or int(length) >= result.len: reject()
  result.setLen(int(length))

proc submitPublicNamed(app,mode:string; payload:seq[string]) {.noreturn.} =
  # The same bounded native submission is used by public desktop requests
  # and the independently confined ChatGPT capture owner.
  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  var fields = initTable[string,string]()
  for (name,value) in [("PATH",applicationPath),("LANG","C.UTF-8"),("LC_ALL","C.UTF-8"),("TZ","UTC")]:
    fields[name] = value
  for name in ["DBUS_SESSION_BUS_ADDRESS","WAYLAND_DISPLAY","LABWC_SESSION_OWNER","XDG_ACTIVATION_TOKEN"]:
    if existsEnv(name) and (name != "XDG_ACTIVATION_TOKEN" or getEnv(name).len > 0):
      fields[name] = getEnv(name)
  if getEnv("LABWC_DEBUG_PROFILE").len > 0:
    for name in ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID","LABWC_DEBUG_EXECUTABLE"]:
      fields[name] = getEnv(name)
    if diagnosticSession(fields).len == 0: reject()
  if fields.getOrDefault("WAYLAND_DISPLAY").len == 0:
    var address = fields.getOrDefault("DBUS_SESSION_BUS_ADDRESS").strip()
    if address.len == 0: address = "unix:path=" & runtimeSocket(account,"bus")
    validateBusAddress(address,account.runtime & "/bus")
    let display = discoverPublic("--recover-wayland",address)
    if not display.endsWith("\n") or display.len notin 2..129: reject("WAYLAND_DISPLAY recovery failed")
    fields["WAYLAND_DISPLAY"] = display[0..^2]
    fields["DBUS_SESSION_BUS_ADDRESS"] = address
  # Optional DevOps tools are discovered inside the sandbox resource owner.
  # Never copy a shell's arbitrary exports or source its startup scripts.
  var token = newString(32)
  if randomRaw(addr token[0]) != 0: reject()
  let unit = unitPrefix(app) & token & ".service"
  let wait = if app == "chatgpt" or getEnv(menuMarker) == "1": "--wait" else: "--detach"
  # No ambient environment is re-imported. The existing dispatcher admits
  # the account, modes, socket identities, resource preferences and service.
  runSessionDispatch(@["--dispatch",app,mode,unit,wait,"--"] & payload,
    publicSubmission=true,publicFields=fields)

proc runChatgptCapture*(arguments:seq[string]) {.noreturn.} =
  if arguments.len<3 or arguments[0]!="--chatgpt-capture" or
      not arguments[1].startsWith("--mode=") or arguments[2]!="--":
    reject("invalid chatgpt capture invocation")
  let mode=arguments[1][7..^1]
  let lbl=launcherConfinementLabel()
  if not isLaunchModeBase(mode) or
      (not matchesConfinementBase(lbl, "labwc-chatgpt") and not isUnconfinedOrAbsent(lbl)):
    reject("chatgpt capture requires labwc-chatgpt confinement")
  if isUnconfinedOrAbsent(lbl):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
  for marker in [nativeMarker,compatibilityMarker,bitwardenMarker]:
    if getEnv(marker).len!=0:reject("nested session marker forbidden")
  if armDispatch()!=0:reject("failed to arm dispatch deadline")
  submitPublicNamed("chatgpt",mode,arguments[3..^1])

proc runPublicLaunch*(arguments: seq[string]) {.noreturn.} =
  ## Public dispatch trusts only the bounded native resolver. Registered
  ## identities use compiled profiles; generic identities select a trusted
  ## direct vendor executable, never the caller-supplied desktop path.
  if arguments.len < 4 or arguments[0] != "--desktop-launch" or
      arguments[3] != "--" or arguments[1].len notin 9..255 or
      not isDesktopAction(arguments[2]): reject("invalid desktop launch request")
  # Only the named launcher may select a public identity. In particular,
  # the dedicated ChatGPT domain must not use this route to select other apps.
  let inherited=matchesConfinementBase(publicDesktopDispatchLabel(), "labwc-app//app-bwrap")
  if inherited and arguments[1] != "thunar.desktop" and arguments[1] != "l3afpad.desktop":
    reject("nested sandbox may only launch thunar or l3afpad")
  for marker in [nativeMarker,compatibilityMarker,bitwardenMarker]:
    if getEnv(marker).len != 0: reject("nested session marker forbidden")
  if armDispatch() != 0: reject("failed to arm dispatch deadline")
  let resolved = discoverPublic("--resolve-desktop-launch",arguments[1],arguments[2]).split('\t')
  if resolved.len==5 and resolved[0]=="webapp":
    when defined(webappEnabled):
      let lbl = launcherConfinementLabel()
      if inherited or (not matchesConfinementBase(lbl, "labwc-app") and not isUnconfinedOrAbsent(lbl)):
        reject("webapp launch requires labwc-app confinement")
      let appId = resolved[1]
      let gpuMode = resolved[2]
      let profileOverride = resolved[3]
      let managedRev = resolved[4]
      if not validWebAppId(appId) or not isLaunchModeBase(gpuMode) or
          (profileOverride != "default" and profileOverride != "ephemeral") or not validPolicyRevision(managedRev):
        reject()
      var maintenanceOp = ""
      let extra = arguments[4..^1]
      if extra.len == 1 and extra[0].startsWith("--maintenance="):
        maintenanceOp = extra[0][14..^1]
        if not isWebAppMaintenanceOp(maintenanceOp):
          reject()
      elif extra.len != 0:
        reject()
      let account = discoverDesktopAccount()
      assertSessionOpen(account)
      let preferences = applicationPreferences(ownerAnchor, preferencesRoot, "webapp")
      if preferences.policyRevision != managedRev: reject()
      # Intersect per-app user resource limits with root webapp.lua ceilings (stricter cap wins).
      var effCpuWeight = preferences.transient.cpuWeight
      var effMemoryMax = preferences.transient.memoryMaxBytes
      var effTasksMax = preferences.transient.tasksMax
      var effStartSec = if preferences.transient.timeoutStartSec == 0: 30 else: preferences.transient.timeoutStartSec
      var effStopSec = if preferences.transient.timeoutStopSec == 0: 20 else: preferences.transient.timeoutStopSec
      block:
        let reg = openRegistrySnapshot(account)
        defer: closeRegistry(reg)
        let snap = registrySnapshot(reg, appId)
        if not snap.root.available: reject()
        let eff = resolveSettings(snap.root.defaults, snap.personal, snap.record.settings, snap.root.policy).effective
        if eff.hasKey(cpuWeight) and eff[cpuWeight].kind == intValue and eff[cpuWeight].number > 0:
          let u = int(eff[cpuWeight].number)
          effCpuWeight = if effCpuWeight > 0: min(effCpuWeight, u) else: u
        if eff.hasKey(memoryMax) and eff[memoryMax].kind == intValue and eff[memoryMax].number > 0:
          let u = uint64(eff[memoryMax].number)
          effMemoryMax = if effMemoryMax > 0'u64: min(effMemoryMax, u) else: u
        if eff.hasKey(tasksMax) and eff[tasksMax].kind == intValue and eff[tasksMax].number > 0:
          let u = uint32(eff[tasksMax].number)
          effTasksMax = if effTasksMax > 0'u32: min(effTasksMax, u) else: u
        if eff.hasKey(startTimeout) and eff[startTimeout].kind == intValue and eff[startTimeout].number > 0:
          effStartSec = min(effStartSec, int(eff[startTimeout].number))
        if eff.hasKey(stopTimeout) and eff[stopTimeout].kind == intValue and eff[stopTimeout].number > 0:
          effStopSec = min(effStopSec, int(eff[stopTimeout].number))
      var fields = initTable[string,string]()
      for (name,value) in [("HOME",account.home),("USER",account.name),("LOGNAME",account.name),
          ("XDG_RUNTIME_DIR",account.runtime),("PATH",applicationPath),
          ("LANG","C.UTF-8"),("LC_ALL","C.UTF-8"),("TZ","UTC"),
          ("LABWC_SESSION_OWNER","desktop"),("LABWC_SESSION_APP","1"),("SYSTEMD_COLORS","0")]:
        fields[name] = value
      var address = getEnv("DBUS_SESSION_BUS_ADDRESS").strip()
      if address.len == 0: address = "unix:path=" & runtimeSocket(account,"bus")
      validateBusAddress(address, account.runtime & "/bus")
      fields["DBUS_SESSION_BUS_ADDRESS"] = address
      var display = getEnv("WAYLAND_DISPLAY")
      if display.len == 0 and maintenanceOp.len == 0:
        let recovered = discoverPublic("--recover-wayland", address)
        if not recovered.endsWith("\n") or recovered.len notin 2..129: reject()
        display = recovered[0..^2]
      if maintenanceOp.len == 0:
        if display == "bus" or not validRuntimeName(display): reject()
        discard runtimeSocket(account, display)
        fields["WAYLAND_DISPLAY"] = display
      let actToken = getEnv("XDG_ACTIVATION_TOKEN")
      if actToken.len in 1..4096:
        var validTok = true
        for ch in actToken:
          if ord(ch) < 32 or ord(ch) == 127: validTok = false
        if validTok: fields["XDG_ACTIVATION_TOKEN"] = actToken
      var instance = newString(32)
      if randomRaw(addr instance[0]) != 0: reject()
      let unit = webAppSessionUnitName(appId, instance)
      let waited = maintenanceOp.len > 0 or getEnv(menuMarker) == "1"
      var unsetList = @[
        "LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","LD_ORIGIN_PATH",
        "DISPLAY","XAUTHORITY","WAYLAND_SOCKET","DBUS_SYSTEM_BUS_ADDRESS",
        "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS","WEBKIT_DISABLE_COMPOSITING_MODE",
        "WEBKIT_DISABLE_DMABUF_RENDERER","WEBKIT_FORCE_SANDBOX","WEBKIT_INSPECTOR_SERVER",
        "WEBKIT_INSPECTOR_HTTP_SERVER","WPE_BACKEND_LIBRARY","WPE_PLATFORM_HEADLESS",
        "GTK_DEBUG","GTK_MODULES",nativeMarker,compatibilityMarker,bitwardenMarker,menuMarker
      ]
      var argv = @[managerExecutable,"--user","--quiet","--slice=app.slice","--collect",
        "--service-type=exec","--expand-environment=no","--unit=" & unit,
        "--description=Labwc Web App " & appId,
        "--property=Requisite=labwc-session.target","--property=PartOf=labwc-session.target",
        "--property=ConditionPathExists=!" & account.runtime & "/labwc-session-closing",
        "--property=ExitType=main","--property=KillMode=control-group",
        "--property=TimeoutStartSec=" & $effStartSec & "s",
        "--property=TimeoutStopSec=" & $effStopSec & "s",
        "--property=SendSIGKILL=yes","--property=Restart=no","--property=UMask=0077",
        "--property=UnsetEnvironment=" & unsetList.join(" "),
        "--working-directory=" & account.home]
      if waited: argv.add("--wait")
      else: argv.add(["--no-block","--property=StandardOutput=null","--property=StandardError=null"])
      if effCpuWeight != 0: argv.add("--property=CPUWeight=" & $effCpuWeight)
      if preferences.transient.ioWeight != 0: argv.add("--property=IOWeight=" & $preferences.transient.ioWeight)
      if preferences.transient.niceEncoded != 0: argv.add("--property=Nice=" & $(preferences.transient.niceEncoded - 1))
      if effMemoryMax != 0'u64: argv.add("--property=MemoryMax=" & $effMemoryMax)
      if effTasksMax != 0'u32: argv.add("--property=TasksMax=" & $effTasksMax)
      var envNames: seq[string]
      var envList: seq[string]
      for k, v in fields:
        envNames.add(k)
        envList.add(k & "=" & v)
      envNames.sort()
      for k in envNames:
        argv.add("--setenv=" & k)
      argv.add(["--", logger, "labwc-webapp-" & appId, "--", managedEntry,
        "--webapp-reentry", "--id=" & appId, "--instance=" & instance,
        "--gpu=" & gpuMode, "--profile=" & profileOverride, "--revision=" & managedRev])
      if maintenanceOp.len > 0:
        argv.add("--maintenance=" & maintenanceOp)
      argv.add("--")
      if trustedManagerRaw(ownerAnchor.cstring, managerExecutable.cstring) == 0: reject()
      assertSessionOpen(account)
      disarmDispatch()
      unblockShutdown()
      execExplicit(argv, envList)
    else:
      reject()
  if resolved.len==3 and resolved[0]=="generic":
    if (not isLaunchModeBase(resolved[1]) and resolved[1] != "temporary") or resolved[2].len==0 or
        not validDesktopId(arguments[1]):reject()
    if trustedManagerRaw(ownerAnchor.cstring,managedEntry.cstring)==0:reject()
    disarmDispatch()
    unblockShutdown()
    execInherited(@[managedEntry,"--generic-reentry","wayland",resolved[1],arguments[1],"--",resolved[2]] & arguments[4..^1])
  if inherited:reject()
  if resolved.len != 2 or not validApp(resolved[0]) or resolved[1] notin launchModes or
      resolved[0] == "help": reject()
  let app = resolved[0]
  let mode = resolved[1]
  let payload = arguments[4..^1]
  if app == "chatgpt" and isLaunchModeBase(mode):
    # The dedicated capture domain still owns its exact original entry.
    if trustedManagerRaw(ownerAnchor.cstring,captureExecutable.cstring) == 0: reject()
    disarmDispatch()
    unblockShutdown()
    execInherited(@[captureExecutable,mode] & payload)
  submitPublicNamed(app,mode,payload)

proc admittedHelpDisplay(requested, active: string): string =
  ## An owned socket is not necessarily the active Labwc compositor:
  ## private compatibility sessions and old sockets can have the same uid.
  if not validRuntimeName(active) or not active.startsWith("wayland-") or
      active.len <= "wayland-".len: reject()
  if requested.len != 0 and requested != active: reject()
  active

proc runHelpLaunch*(arguments: seq[string]) {.noreturn.} =
  if arguments.len < 2 or arguments[0] != "--help-launch" or arguments[1] != "--" or
      not validManagedRequest("auto", arguments[2..^1]): reject()
  if armDispatch() != 0: reject()
  requireHelpConfinement(helpSubmitDomain)
  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  # Even an explicitly supplied owned socket must agree with the active
  # manager/compositor generation. Missing display values use the same
  # read-only recovery, never a scan or guessed wayland-0.
  let socket = runtimeSocket(account,"bus")
  let explicit = getEnv("DBUS_SESSION_BUS_ADDRESS")
  let address = if explicit.len == 0: "unix:path=" & socket else: explicit
  validateBusAddress(address, socket)
  let active = recoverActivationDisplay(address)
  let display = admittedHelpDisplay(getEnv("WAYLAND_DISPLAY"), active)
  putEnv("DBUS_SESSION_BUS_ADDRESS", address)
  putEnv("WAYLAND_DISPLAY", display)
  var token = newString(32)
  if randomRaw(addr token[0]) != 0: reject()
  # The shared dispatcher revalidates the full explicit environment and
  # applies its own six-second admission deadline before the manager exec.
  runSessionDispatch(@["--dispatch","help","auto","labwc-native-help-" & token &
    ".service","--detach","--"] & arguments[2..^1], helpSubmission = true)

proc helpBaseEnvironment(packet: string): tuple[mode, policyRevision: string, fields: Table[string,string]] =
  # Consume only the shared native reentry packet, not an ambient marker
  # or shell-expanded defaults.
  if packet.len == 0 or packet.len > 512*1024 or packet[^1] != '\0': reject()
  let records = packet.split('\0')
  const prefix = "LABWC_NATIVE_ENVIRONMENT_V4=help:"
  if records.len < 3 or not records[0].startsWith(prefix): reject()
  let header = records[0][prefix.len..^1]
  let sep = header.find(':')
  if sep <= 0: reject()
  result.mode = header[0..<sep]
  result.policyRevision = header[sep+1..^1]
  if (result.mode != "launch" and result.mode != "intel" and result.mode != "nvidia") or
      not validPolicyRevision(result.policyRevision): reject()
  result.fields = initTable[string,string]()
  for record in records[1..^2]:
    let equal = record.find('=')
    if equal <= 0: reject()
    let name = record[0..<equal]
    if not validEnvironmentName(name) or name in forbiddenNames or
        name.startsWith("LD_") or result.fields.hasKey(name): reject()
    result.fields[name] = record[equal+1..^1]
  # Help renders document content, not a GL canvas. Use its own Cairo
  # renderer policy rather than inheriting the desktop EGL dependency.
  # Disable AT-SPI cleanly; the session does not run an AT-SPI bus and
  # labwc-help sets GDK_DEBUG=no-portals, so GTK_A11Y=atspi floods warnings.
  result.fields.del("NO_AT_BRIDGE")
  for fixedIndex in 0..<diagnosticNames.len:
    let name = diagnosticNames[fixedIndex]
    result.fields.del(name)
  for (name,value) in [("GDK_BACKEND","wayland"),("GTK_A11Y","none"),
      ("GTK_CSD","0"),("GSK_RENDERER","cairo"),("GDK_DISABLE","gl,vulkan,dmabuf")]:
    result.fields[name] = value

proc runHelpReentry*(arguments: seq[string]) {.noreturn.} =
  if arguments.len < 3 or arguments[0] != "--help-reentry" or arguments[2] != "--" or
      not validManagedRequest(arguments[1],arguments[3..^1]): reject()
  if armDispatch() != 0: reject()
  requireHelpConfinement(helpReentryDomain)
  # Host ownership and kernel membership are independent of any copied
  # environment marker. The shared discovery code owns mode/default admission.
  if systemOwnerUid(ownerAnchor) != 0: reject()
  let account = discoverDesktopAccount()
  requireManagedSession("help")
  assertSessionOpen(account)
  let profile = profileFor(scopeManaged,"help")
  if profile.executable != helpExecutable: reject()
  for executable in [helpExecutable, helpWrapper, payloadGate]:
    if releaseMemberRaw(executable.cstring, 0o755) == 0: reject()
  for member in ["catalog.json","theme.json","manifest.json"]:
    if releaseMemberRaw((helpRoot & "/" & member).cstring, 0o644) == 0: reject()
  var admitted = helpBaseEnvironment(prepareSessionReentry("help",arguments[1]))
  let preferences = applicationPreferences(ownerAnchor, preferencesRoot, "help")
  if preferences.policyRevision != admitted.policyRevision: reject()
  if arguments[1] != "auto" and admitted.mode != arguments[1]: reject()
  let bus = runtimeSocket(account,"bus")
  validateBusAddress(admitted.fields.getOrDefault("DBUS_SESSION_BUS_ADDRESS"),bus)
  let address = admitted.fields.getOrDefault("DBUS_SESSION_BUS_ADDRESS")
  let requestedDisplay = admitted.fields.getOrDefault("WAYLAND_DISPLAY")
  # Revalidate after transient-service creation. No stale or nested
  # socket reaches GTK.
  if requestedDisplay.len == 0: reject()
  let display = admittedHelpDisplay(requestedDisplay, recoverActivationDisplay(address))
  discard runtimeSocket(account,display)
  if admitted.mode == "intel" or admitted.mode == "nvidia":
    let helpMode = if admitted.mode == "nvidia": modeNvidia else: modeIntel
    let helpGfx = preferences.effectiveGraphics(profile.defaultRenderer, helpMode)
    if helpGfx.acceleration:
      var gpu = GpuSelection()
      try:
        gpu = discoverGpu(admitted.mode,gpuRoots,0)
      except ValueError:
        if not helpGfx.fallbackSoftware: raise
      if gpu.available:
        for name,value in gpuEnvironment(gpu,gpuRoots.dev,gpuRoots.egl):
          if value.kind != JString: reject()
          admitted.fields[name] = value.getStr()
      elif not helpGfx.fallbackSoftware:
        reject()
      else:
        for name in gpuSelectorNames: admitted.fields.del(name)
        admitted.fields["LIBGL_ALWAYS_SOFTWARE"] = "1"
        admitted.fields["GSK_RENDERER"] = "cairo"
        admitted.fields["GDK_DISABLE"] = "vulkan,gl,egl"
  var environment: seq[string]
  for name,value in admitted.fields:
    environment.add(name & "=" & value)
  environment.sort()
  assertSessionOpen(account)
  disarmDispatch()
  unblockShutdown()
  execExplicit(@[payloadGate,"--direct","help",admitted.mode,admitted.policyRevision,
    profile.executable,"--"] & arguments[3..^1],environment)


# Generic service recipes do not confer named application capabilities.
# Reuse the same service manager, logging owner and private cleanup contract.
const
  genericFoot = "__INSTALLER_PATH_DIR_USR__/bin/foot"
  genericAppearance = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance"
  genericTweaks = "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks"
  genericQt = "__INSTALLER_PATH_DIR_USR__/bin/qt6ct"
  genericState = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state"
  genericTerminals = [genericFoot,"__INSTALLER_PATH_DIR_USR__/bin/kitty",
    "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator","__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"]
  genericCapture = ["__INSTALLER_PATH_DIR_USR__/bin/wireshark",
    "__INSTALLER_PATH_DIR_USR__/bin/tshark","__INSTALLER_PATH_DIR_USR__/bin/dumpcap"]
  genericAdmin = ["__INSTALLER_PATH_DIR_USR__/bin/thunar","__INSTALLER_PATH_DIR_USR__/bin/Thunar",
    "__INSTALLER_PATH_DIR_USR__/bin/timeshift-launcher",
    "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-timeshift-gtk",
    "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/mullvad-vpn",
    "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/waypaper",genericAppearance,genericTweaks,genericQt]
  # These names must not enter the generic service from either the submitted
  # environment or the manager's activation environment. GPU selectors below
  # are distinct: the admitted selected GPU may intentionally set them.
  genericForbidden* = ["DISPLAY","XAUTHORITY","WAYLAND_SOCKET","WLR_XWAYLAND","XWAYLAND",
    "XWAYLAND_FORCE_SCALE","XWAYLAND_NO_GLAMOR","XWAYLAND_PATH","XWAYLAND_RESTART_DELAY",
    "_XWAYLAND_GLOBAL_OUTPUT_SCALE","GTK_THEME","PYTHONPATH","PYTHONHOME",
    "PYTHONINSPECT","PYTHONSTARTUP","BASH_ENV","ENV","ELECTRON_RUN_AS_NODE",
    "ELECTRON_NO_SANDBOX","NODE_OPTIONS","SYSTEMD_BUS_ADDRESS","SYSTEMD_UNIT_PATH",
    "DBUS_SYSTEM_BUS_ADDRESS","DBUS_STARTER_ADDRESS","DBUS_STARTER_BUS_TYPE","GLIBC_TUNABLES","GCONV_PATH","LOCPATH",
    nativeMarker,compatibilityMarker,bitwardenMarker,menuMarker,"LABWC_SESSION_NESTED"]
  genericUnset* = ["LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","LD_ORIGIN_PATH",
    "LD_DEBUG","LD_DEBUG_OUTPUT","LD_PROFILE","LD_PROFILE_OUTPUT","LD_TRACE_LOADED_OBJECTS",
    "GBM_BACKEND","DRI_PRIME","LIBVA_DRIVER_NAME","NVD_BACKEND","__GLX_VENDOR_LIBRARY_NAME",
    "__NV_PRIME_RENDER_OFFLOAD","__VK_LAYER_NV_optimus","VK_ICD_FILENAMES","VK_DRIVER_FILES",
    "MESA_LOADER_DRIVER_OVERRIDE","LIBGL_ALWAYS_SOFTWARE",
    "LABWC_CONFIGURED_ENVIRONMENT_NAMES","LABWC_PID","NVD_DRM_DEVICE","MOZ_DRM_DEVICE",
    "__EGL_VENDOR_LIBRARY_FILENAMES","__EGL_VENDOR_LIBRARY_DIRS",
    "__NV_PRIME_RENDER_OFFLOAD_PROVIDER","MESA_VK_DEVICE_SELECT","MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE"]

proc genericHex(value:string; size:int):bool =
  if value.len!=size:return false
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}:return false
  true

proc genericLabel(application:string):string =
  if not validWorkingDirectory(application):reject()
  for rune in runes(extractFilename(application)):
    let cp=int(rune)
    if cp in 0..127 and char(cp) in {'a'..'z','A'..'Z','0'..'9','_','-'}:
      result.add(char(cp))
    else:result.add('-')
    if result.len==48:break
  if result.len==0:result="app"

proc genericUnitPrefix(kind,application,executable:string):string =
  if not isGenericKind(kind):reject()
  if kind=="wayland" and executable==genericAppearance:return "labwc-desktop-appearance-"
  "labwc-" & kind & "-" & genericLabel(application) & "-"

proc allocateGenericUnit(kind,application,executable:string):string =
  var token=newString(32)
  if randomRaw(addr token[0])!=0:reject()
  genericUnitPrefix(kind,application,executable) & token & ".service"

proc normalizeGenericPayload(kind:string; application:var string; payload:var seq[string]) =
  const client="__INSTALLER_PATH_DIR_USR__/bin/footclient"
  if kind=="wayland" and application==client and payload == @[client]:
    application=genericFoot
    payload[0]=genericFoot

const waybarHandoff = ["LABWC_WAYBAR_STATE_BUTTON","LABWC_WAYBAR_ACTION_ID","LABWC_TERMINAL_TITLE"]

proc genericWaybarTerminal(arguments:seq[string]; fields:Table[string,string]):bool =
  if arguments.len==0 or arguments[0] notin genericTerminals[0..2]:return false
  let button=fields.getOrDefault("LABWC_WAYBAR_STATE_BUTTON")
  let identity=fields.getOrDefault("LABWC_WAYBAR_ACTION_ID")
  let home=fields.getOrDefault("HOME")
  if not isWaybarButton(button) or not genericHex(identity,32) or
      not validWorkingDirectory(home):return false
  for part in home.split('/')[1..^1]:
    if part.len == 0 or part == "." or part == "..":return false
  for ch in home:
    if ord(ch)<32 or ord(ch)==127:return false
  let suffix="-" & identity[0..<8]
  let title="Labwc-" & (case button
    of "cpu":"CPU"
    of "memory":"Memory"
    else:"Storage") & suffix
  if fields.getOrDefault("LABWC_TERMINAL_TITLE")!=title:return false
  var expected= @[arguments[0],"--title",title]
  if arguments[0]!="__INSTALLER_PATH_DIR_USR__/bin/kitty":expected.add("-e")
  if button=="storage":
    expected.add(["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-action","--run","storage-overview"])
  else:
    expected.add(["__INSTALLER_PATH_DIR_USR_BIN__/env",
      "XDG_CONFIG_HOME=" & home & "/.config/btop/profiles/" & button,"btop"])
  arguments==expected

proc genericFootClose(arguments:seq[string]; fields:Table[string,string]):bool =
  if arguments in [@[genericFoot],@[genericFoot,"-e","btop"],
      @[genericFoot,"-e","__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/nmtui"]]:return true
  arguments.len>0 and arguments[0]==genericFoot and genericWaybarTerminal(arguments,fields)

proc buildGenericUnitArguments*(kind,mode,unit,application,workingDirectory,runtime:string;
    arguments:seq[string]; fields:Table[string,string]; waited:bool;
    transient:TransientPreferences=TransientPreferences()):seq[string] =
  if not isGenericKind(kind) or (mode != "launch" and mode != "intel" and mode != "nvidia") or
      not validWorkingDirectory(workingDirectory) or not validWorkingDirectory(runtime) or
      arguments.len==0 or arguments.len>4096 or not validWorkingDirectory(arguments[0]):reject()
  var argumentBytes=0
  for argument in arguments:
    if '\0' in argument or argument.len>131071:reject()
    argumentBytes+=argument.len+1
    if argumentBytes>1024*1024:reject()
  let label=genericLabel(application)
  let executable=arguments[0]
  let wayland=kind=="wayland"
  let isAppearance=wayland and executable==genericAppearance
  let prefix=genericUnitPrefix(kind,application,executable)
  if not unit.startsWith(prefix) or not unit.endsWith(".service") or
      unit.len!=prefix.len+40 or not genericHex(unit[prefix.len..<prefix.len+32],32):reject()
  # Original vendor identity names diagnostics; the registered entrypoints
  # perform independent admission.
  if executable!=application and not isRegisteredEntry(executable):reject()
  if fields.len>256 or fields.getOrDefault("LABWC_SESSION_APP")!="1":reject()
  var names:seq[string]
  var bytes=0
  for name,value in fields:
    if not validEnvironmentName(name) or '\0' in value or name.len+value.len+1>131071:reject()
    if name in genericForbidden or (name.startsWith("DBUS_") and name != "DBUS_SESSION_BUS_ADDRESS") or name.startsWith("LD_") or name.startsWith("BASH_FUNC_") or
        name.startsWith("LABWC_PAYLOAD_") or name.startsWith("XWAYLAND_") or
        (name=="LABWC_PID" and not (wayland and executable==genericTweaks)):reject()
    bytes+=name.len+value.len+2
    if bytes>512*1024:reject()
    names.add(name)
  names.sort()
  let isThunar=wayland and isThunarExecutable(executable)
  let isCapture=wayland and executable in genericCapture
  let isFocuswriter=wayland and application=="__INSTALLER_PATH_DIR_USR__/bin/focuswriter"
  let isFoot=wayland and executable==genericFoot
  let isDebugView=isFoot and arguments.len==5 and
    arguments[1..3] == @["-e","__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session","view"] and genericHex(arguments[4],24)
  let edgeBase=extractFilename(executable)
  let isEdge=not wayland and (edgeBase == "microsoft-edge" or edgeBase == "microsoft-edge-stable")
  let hostAdmin=isCapture or (wayland and (executable in genericAdmin or executable in genericTerminals)) or
    (wayland and arguments.len>=2 and arguments[0..1] == @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-remote-desktop","_connect"]) or
    (not wayland and (executable == "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-vpn" or
                      executable == "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-gui"))
  let button=fields.getOrDefault("LABWC_WAYBAR_STATE_BUTTON")
  let identity=fields.getOrDefault("LABWC_WAYBAR_ACTION_ID")
  let hasStateFields=fields.hasKey("LABWC_WAYBAR_STATE_BUTTON") or fields.hasKey("LABWC_WAYBAR_ACTION_ID")
  if hasStateFields and (not isWaybarButton(button) or not genericHex(identity,32)):reject()
  # Consume this one-shot handoff only for the exact terminal invocation.
  # An unrelated launch must not own or clear another monitor's state.
  let hasState=wayland and hasStateFields and genericWaybarTerminal(arguments,fields)
  if isThunar and (fields.getOrDefault("GDK_DEBUG")!="nogl" or
      fields.getOrDefault("GIO_USE_VFS")!="gvfs" or
      fields.getOrDefault("GIO_USE_VOLUME_MONITOR")!="GProxyVolumeMonitorLabwc"):reject()
  if isFocuswriter and fields.getOrDefault("TMPDIR")!=runtime & "/labwc-focuswriter-tmp":reject()
  let isConfiguredSupervisor = arguments.len >= 5 and
    arguments[0] == "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-supervisor"
  if fields.hasKey("LABWC_CONFIGURED_ENVIRONMENT_NAMES") and not isConfiguredSupervisor:reject()
  var unset:seq[string]
  unset.add(genericForbidden)
  for fixedIndex in 0..<genericUnset.len:
    let name = genericUnset[fixedIndex]
    if name notin names:unset.add(name)
  var absent:seq[string]
  for fixedIndex in 0..<diagnosticNames.len:
    let name = diagnosticNames[fixedIndex]
    if name notin names and name notin unset:absent.add(name)
  absent.sort()
  unset.add(absent)
  for fixedIndex in 0..<waybarHandoff.len:
    let name = waybarHandoff[fixedIndex]
    if name notin unset:unset.add(name)
  result = @[managerExecutable,"--user","--quiet","--collect"]
  if waited:result.add("--wait")
  result.add(["--service-type=exec","--expand-environment=no","--slice=app.slice",
    "--unit=" & unit,"--description=Labwc " & kind & " application: " & label,
    "--property=Requisite=labwc-session.target",
    "--property=After=labwc-session.target" & (if isThunar:
      " gvfs-daemon.service labwc-gvfs-volume-monitor.service thunar.service" else:""),
    "--property=PartOf=labwc-session.target" & (if hasState:" waybar.service" else:"")])
  if isFocuswriter:result.add(["--property=RuntimeDirectory=labwc-focuswriter-tmp",
    "--property=RuntimeDirectoryMode=0700","--property=RuntimeDirectoryPreserve=yes"])
  if isThunar:result.add(["--property=Wants=gvfs-daemon.service",
    "--property=Requires=labwc-gvfs-volume-monitor.service thunar.service","--property=PrivateMounts=no"])
  if isCapture:result.add(["--property=PrivateNetwork=no","--property=PrivateMounts=no"])
  if transient.cpuWeight notin 0..10000 or transient.ioWeight notin 0..10000 or
      transient.niceEncoded notin 0..20 or transient.timeoutStartSec notin 0..120 or
      transient.timeoutStopSec notin 0..20 or transient.tasksMax > 65535'u32 or
      (transient.memoryMaxBytes != 0 and
       (transient.memoryMaxBytes < minMemoryMaxBytes or
        transient.memoryMaxBytes > maxMemoryMaxBytes)): reject()
  let genericStartSec = if transient.timeoutStartSec == 0: 10 else: transient.timeoutStartSec
  result.add(["--property=ExitType=main","--property=ConditionPathExists=!" & runtime & "/labwc-session-closing",
    "--property=KillMode=" & (if isFoot:"mixed" else:"control-group"),
    "--property=TimeoutStartSec=" & $genericStartSec & "s","--property=TimeoutStopSec=" &
      $(if transient.timeoutStopSec==0:20 else:transient.timeoutStopSec) & "s",
    "--property=SendSIGKILL=yes","--property=Restart=no","--property=UMask=0077",
    "--property=StandardInput=null","--property=StandardOutput=null","--property=StandardError=null",
    "--property=SyslogIdentifier=labwc-" & label,"--property=LimitCORE=0","--property=NoNewPrivileges=no"])
  if transient.cpuWeight!=0:result.add("--property=CPUWeight=" & $transient.cpuWeight)
  if transient.ioWeight!=0:
    result.add("--property=IOWeight=" & $transient.ioWeight)
  if transient.niceEncoded!=0:result.add("--property=Nice=" & $(transient.niceEncoded-1))
  if transient.memoryMaxBytes!=0:result.add("--property=MemoryMax=" & $transient.memoryMaxBytes)
  if transient.tasksMax!=0:result.add("--property=TasksMax=" & $transient.tasksMax)
  if (isFoot and genericFootClose(arguments,fields)) or isEdge:result.add("--property=SuccessExitStatus=1")
  if isDebugView:result.add("--property=SuccessExitStatus=2")
  if isAppearance:result.add("--property=SuccessExitStatus=3")
  if isFoot:result.add("--property=ExecStopPost=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-terminal-result")
  if hostAdmin:result.add(["--property=PrivatePIDs=no","--property=PrivateUsers=no"])
  else:result.add(["--property=PrivateTmp=yes","--property=PrivateIPC=yes","--property=ProtectSystem=full"])
  if hasState:result.add(["--property=ExecStartPre=" & genericState & " start " & button & " " & identity,
    "--property=ExecStopPost=" & genericState & " cleanup " & button & " " & identity])
  if wayland and (executable == genericTweaks or executable == genericQt):result.add("--property=PrivateIPC=no")
  if wayland and executable in genericTerminals:result.add(["--property=ProtectProc=default","--property=ProcSubset=all"])
  result.add(["--property=UnsetEnvironment=" & unset.join(" "),"--working-directory=" & workingDirectory])
  for name in names:
    if name notin waybarHandoff:result.add("--setenv=" & name)
  result.add(["--",logger,"labwc-" & label,"--"])
  result.add(arguments)

proc prepareGenericServiceEnvironment*(kind,application,runtime:string;
    arguments:seq[string]; fields:var Table[string,string]) =
  ## The dispatcher owns the final per-service projection. The parent cannot
  ## choose the Thunar monitor, FocusWriter runtime directory, or configured
  ## environment inventory. No new process or filesystem probe is needed.
  if not isGenericKind(kind) or arguments.len==0 or
      not validWorkingDirectory(runtime):reject()
  let executable=arguments[0]
  let wayland=kind=="wayland"
  let pid=fields.getOrDefault("LABWC_PID")
  fields.del("LABWC_PID")
  if wayland and executable==genericTweaks and pid.len>0:
    if pid.len>10 or pid[0] notin {'1'..'9'}:reject()
    var number=0'i64
    for ch in pid:
      if ch notin {'0'..'9'}:reject()
      number=number*10+int64(ord(ch)-ord('0'))
      if number>2147483647'i64:reject()
    fields["LABWC_PID"]=pid
  if wayland and isThunarExecutable(executable):
    fields["GDK_DEBUG"]="nogl"
    fields["GIO_USE_VFS"]="gvfs"
    fields["GIO_USE_VOLUME_MONITOR"]="GProxyVolumeMonitorLabwc"
  if wayland and application=="__INSTALLER_PATH_DIR_USR__/bin/focuswriter":
    fields["TMPDIR"]=runtime & "/labwc-focuswriter-tmp"
  if extractFilename(application)=="pavucontrol":
    fields["GSK_RENDERER"]="cairo"
    fields["GDK_DISABLE"]="vulkan,gl,egl"
  fields["LABWC_SESSION_APP"]="1"
  fields.del("LABWC_CONFIGURED_ENVIRONMENT_NAMES")

proc genericGraphicsIndex(kind,mode,application:string; payload:seq[string]):int =
  if not isGenericKind(kind) or not validMode(mode) or payload.len==0:reject()
  if isRegisteredEntry(payload[0]):
    # The registered owner performs its own GPU admission after service entry.
    return -1
  if payload[0]!=application:reject()
  0

proc projectGenericGraphics*(kind,mode:string; payload:var seq[string]; index:int;
                            fields:var Table[string,string]; selection:GpuSelection;
                            gfx = EffectiveGraphics(acceleration:true, opengl:true,
                              renderer:"opengl", videoDecode:true, webgl:true,
                              fallbackSoftware:true)) =
  if index!=0 or payload.len==0:reject()
  var effGfx = gfx
  var vulkanIcd = ""
  if effGfx.acceleration and selection.available:
    vulkanIcd = resolveVulkanIcd(gpuRoots, 0, selection.vendor)
    if effGfx.vulkan and vulkanIcd.len == 0:
      if not effGfx.fallbackSoftware: reject()
      effGfx.acceleration = false
      effGfx.opengl = false
      effGfx.vulkan = false
      effGfx.renderer = "software"
      effGfx.videoDecode = false
      effGfx.videoEncode = false
      effGfx.webgpu = false
  let useHw = effGfx.acceleration and selection.available and
              effGfx.renderer != "software" and effGfx.renderer != "cairo" and (effGfx.opengl or effGfx.vulkan)
  let vendor=prepareGenericArguments(kind,mode,payload[index..^1],
    (if useHw: selection else: GpuSelection()),gpuRoots.dev,
    acceleration = useHw, videoDecode = effGfx.videoDecode,
    videoEncode = effGfx.videoEncode, webgl = effGfx.webgl, webgpu = effGfx.webgpu,
    renderer = effGfx.renderer)
  payload=payload[0..<index] & vendor
  for fixedIndex in 0..<gpuSelectorNames.len:
    let name = gpuSelectorNames[fixedIndex]
    fields.del(name)
  if useHw:
    for name,value in gpuEnvironment(selection,gpuRoots.dev,gpuRoots.egl,
        vulkan = effGfx.vulkan, vulkanIcd = vulkanIcd):
      if not effGfx.videoDecode and (name == "LIBVA_DRIVER_NAME" or name == "NVD_BACKEND"): continue
      fields[name]=value.getStr()
    if effGfx.vulkan:
      fields["ANGLE_DEFAULT_PLATFORM"]="vulkan"
      fields["GSK_RENDERER"]="vulkan"
      fields.del("GDK_DISABLE")
      fields["QT_OPENGL"]="desktop"
      fields["QSG_RHI_BACKEND"]="vulkan"
      fields["SDL_RENDER_DRIVER"]="vulkan"
      fields["WGPU_BACKEND"]="vulkan"
  elif (not effGfx.acceleration) or (effGfx.renderer == "software" or effGfx.renderer == "cairo") or
      (not effGfx.opengl and not effGfx.vulkan):
    fields["LIBGL_ALWAYS_SOFTWARE"]="1"
    fields["MOZ_WEBRENDER_SOFTWARE"]="1"
    fields["GSK_RENDERER"]="cairo"
    fields["GDK_DISABLE"]="vulkan,gl,egl"
    fields["QT_OPENGL"]="software"
    fields["QT_QUICK_BACKEND"]="software"
    fields["QSG_RHI_BACKEND"]="software"
    fields["SDL_RENDER_DRIVER"]="software"
    fields.del("ANGLE_DEFAULT_PLATFORM")
    fields.del("WGPU_BACKEND")
  fields["QTWEBENGINE_CHROMIUM_FLAGS"]=genericQtFlags(
    (if useHw: selection else: GpuSelection()),gpuRoots.dev,useHw,effGfx.renderer)

proc submitGeneric*(kind,mode,sourceExecutable,desktopId,requested:string; waited:bool;
                    command:seq[string]; fields:var Table[string,string]) {.noreturn.} =
  ## Internal typed handoff only. The public dispatcher no longer accepts a
  ## caller-constructed generic payload or service environment.
  if command.len==0 or not isGenericKind(kind) or not validMode(mode):reject()
  requireGenericDispatchConfinement()
  if armDispatch()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  var original:seq[string]
  for name,value in fields:
    original.add(name & "=" & value)
  validateConfiguredIdentity(account,original)
  var application=sourceExecutable
  if desktopId.len>0 and not validDesktopId(desktopId):reject()
  let preferences=genericPreferences(ownerAnchor,preferencesRoot,desktopId,
    allowEnrolledProfile = true)
  if desktopId.len>0 and optionalApplicationFromDesktop(ownerAnchor,preferencesRoot,desktopId).len!=0:reject()
  let selected=genericLaunchMode(preferences,requested)
  var payload=command
  let namedDelegation=payload[0]==managedEntry
  if mode!=selected:reject()
  let diagLabel = if desktopId.len > 0: desktopId else: genericLabel(application)
  let diagPolicy = dispatchDiagPolicy(preferences, diagLabel)
  let graphicsIndex=genericGraphicsIndex(kind,mode,application,payload)
  if graphicsIndex>=0:
    if kind=="electron":
      case extractFilename(expandFilename(payload[graphicsIndex]))
      of "sh", "bash", "dash", "zsh", "fish": reject()
      else: discard
    let modeVal = case mode
      of "intel": modeIntel
      of "nvidia": modeNvidia
      else: modeLaunch
    var gfx = preferences.effectiveGraphics("opengl", modeVal)
    var selection = GpuSelection()
    if gfx.acceleration:
      try:
        selection = discoverGpu(mode,gpuRoots,systemOwnerUid(ownerAnchor))
      except ValueError:
        if not gfx.fallbackSoftware: raise
    if gfx.acceleration and not selection.available:
      if not gfx.fallbackSoftware and (mode == "intel" or mode == "nvidia" or gfx.explicitRenderer): reject()
      gfx.acceleration = false
      gfx.opengl = false
      gfx.vulkan = false
      gfx.renderer = "software"
      gfx.videoDecode = false
      gfx.videoEncode = false
      gfx.webgpu = false
    projectGenericGraphics(kind,mode,payload,graphicsIndex,fields,selection,gfx)
    recordGpuSelection(account.runtime,fields,selection,gpuRoots.dev,diagPolicy)
  normalizeGenericPayload(kind,application,payload)
  prepareGenericServiceEnvironment(kind,application,account.runtime,payload,fields)
  if not namedDelegation and desktopId.len > 0 and
      (hasNetworkSelectors(preferences) or preferences.networkDisabled()):
    # Explicitly administrator-enrolled configured desktop client: route through
    # labwc-configured-supervisor so the broker enforces the selected profile.
    var forwarded: seq[string]
    for name in fields.keys:
      if name == "LABWC_CONFIGURED_ENVIRONMENT_NAMES" or name == "LABWC_PID" or
          name in genericForbidden or name == "LABWC_WAYBAR_STATE_BUTTON" or
          name == "LABWC_WAYBAR_ACTION_ID" or name == "LABWC_TERMINAL_TITLE" or
          name.startsWith("LD_") or name.startsWith("BASH_FUNC_") or
          name.startsWith("LABWC_PAYLOAD_") or
          (name.startsWith("DBUS_") and name != "DBUS_SESSION_BUS_ADDRESS"):
        continue
      forwarded.add(name)
    forwarded.sort()
    fields["LABWC_CONFIGURED_ENVIRONMENT_NAMES"] = forwarded.join(" ")
    payload = @["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-supervisor",
      kind, mode, desktopId, "--"] & payload
  let unit=allocateGenericUnit(kind,application,payload[0])
  let argv=buildGenericUnitArguments(kind,mode,unit,application,
    getCurrentDir(),account.runtime,payload,fields,waited,preferences.transient)
  recordServiceUnit(account.runtime,unit,application,fields,diagPolicy)
  recordFinalEnvironment(account.runtime,fields,diagPolicy)
  var environment:seq[string]
  for name,value in fields:
    environment.add(name & "=" & value)
  if trustedManagerRaw(ownerAnchor.cstring,managerExecutable.cstring)==0:reject()
  assertSessionOpen(account)
  disarmDispatch()
  unblockShutdown()
  execExplicit(argv,environment)

proc genericDispatchSelfTest():bool =
  if not diagnosticsSelfTest() or not genericGpuSelfTest():return false
  let fixture="/opt/fixture"
  let selected=GpuSelection(available:true,vendor:"intel",pci:"0000:00:02.0",node:"dri/renderD131")
  let renderer=gpuRoots.dev / selected.node
  var vendor= @[fixture,"--ozone-platform=x11","literal; $HOME",""]
  var gpuFields={"NVD_DRM_DEVICE":"/dev/stale","DRI_PRIME":"stale"}.toTable
  if genericGraphicsIndex("electron","intel",fixture,vendor)!=0:return false
  projectGenericGraphics("electron","intel",vendor,0,gpuFields,selected)
  if vendor[1]!="--render-node-override=" & renderer or vendor[^2..^1] != @["literal; $HOME",""] or
      gpuFields.hasKey("NVD_DRM_DEVICE") or gpuFields.getOrDefault("MOZ_DRM_DEVICE")!=renderer or
      not gpuFields.getOrDefault("QTWEBENGINE_CHROMIUM_FLAGS").startsWith("--render-node-override=" & renderer):return false
  if genericGraphicsIndex("wayland","launch",fixture,@[managedEntry,"chromium"]) != -1:return false
  const client="__INSTALLER_PATH_DIR_USR__/bin/footclient"
  var application=client
  var command= @[client]
  normalizeGenericPayload("wayland",application,command)
  if application!=genericFoot or command != @[genericFoot]:return false
  application=client
  command= @[client,"--title","fixture"]
  normalizeGenericPayload("wayland",application,command)
  if application!=client or command != @[client,"--title","fixture"]:return false
  if genericUnitPrefix("electron","/opt/fixture app","/opt/fixture app")!="labwc-electron-fixture-app-":return false
  if genericUnitPrefix("wayland",genericAppearance,genericAppearance)!="labwc-desktop-appearance-":return false
  const suffix="0123456789abcdef0123456789abcdef.service"
  const runtime="/fixture/runtime"
  let identity=repeat('a',32)
  let home="/home/fixture"
  var fields={"LABWC_SESSION_APP":"1","HOME":home,"TOKEN":"fixture-private-value"}.toTable
  proc recipe(kind:string; args:seq[string]; env:Table[string,string]; app=""; waited=false):seq[string] =
    let application=if app.len==0:args[0] else:app
    let prefix=genericUnitPrefix(kind,application,args[0])
    buildGenericUnitArguments(kind,"launch",prefix & suffix,application,
      "/fixture/work",runtime,args,env,waited)
  # The real preparation path overwrites caller-selected lifecycle fields,
  # retains the compositor PID only for Tweaks, and derives the configured
  # environment list after all projection and one-shot exclusions.
  var prepared={"HOME":home,"LABWC_PID":"999","LABWC_SESSION_APP":"bad",
    "LABWC_CONFIGURED_ENVIRONMENT_NAMES":"foreign","GDK_DEBUG":"foreign",
    "GIO_USE_VFS":"foreign","GIO_USE_VOLUME_MONITOR":"foreign"}.toTable
  let thunarPath="__INSTALLER_PATH_DIR_USR__/bin/thunar"
  prepareGenericServiceEnvironment("wayland",thunarPath,runtime,@[thunarPath],prepared)
  if prepared.getOrDefault("LABWC_SESSION_APP")!="1" or
      prepared.getOrDefault("GDK_DEBUG")!="nogl" or
      prepared.getOrDefault("GIO_USE_VFS")!="gvfs" or
      prepared.getOrDefault("GIO_USE_VOLUME_MONITOR")!="GProxyVolumeMonitorLabwc" or
      prepared.hasKey("LABWC_PID") or prepared.hasKey("LABWC_CONFIGURED_ENVIRONMENT_NAMES"):return false
  let volumePath="__INSTALLER_PATH_DIR_USR__/bin/pavucontrol"
  prepared={"HOME":home,"GSK_RENDERER":"opengl"}.toTable
  prepareGenericServiceEnvironment("wayland",volumePath,runtime,@[volumePath],prepared)
  if prepared.getOrDefault("GSK_RENDERER")!="cairo" or
      prepared.getOrDefault("GDK_DISABLE")!="vulkan,gl,egl":return false
  let focusPath="__INSTALLER_PATH_DIR_USR__/bin/focuswriter"
  prepared={"HOME":home,"TMPDIR":"/foreign"}.toTable
  prepareGenericServiceEnvironment("wayland",focusPath,runtime,@[focusPath],prepared)
  if prepared.getOrDefault("TMPDIR")!=runtime & "/labwc-focuswriter-tmp":return false
  prepared={"HOME":home,"LABWC_PID":"2147483647"}.toTable
  prepareGenericServiceEnvironment("wayland",genericTweaks,runtime,@[genericTweaks],prepared)
  if prepared.getOrDefault("LABWC_PID")!="2147483647":return false
  for bad in ["0","01","-1","2147483648","1x"]:
    prepared["LABWC_PID"]=bad
    var refused=false
    try:prepareGenericServiceEnvironment("wayland",genericTweaks,runtime,@[genericTweaks],prepared)
    except ValueError:refused=true
    if not refused:return false
  prepared={"HOME":home,"TOKEN":"literal","LABWC_WAYBAR_STATE_BUTTON":"cpu",
    "LABWC_WAYBAR_ACTION_ID":identity,"LABWC_TERMINAL_TITLE":"Labwc-CPU-aaaaaaaa",
    "LABWC_CONFIGURED_ENVIRONMENT_NAMES":"foreign"}.toTable
  let ordinaryArgs= @["/usr/bin/fixture"]
  prepareGenericServiceEnvironment("wayland","/usr/bin/fixture",runtime,ordinaryArgs,prepared)
  if prepared.hasKey("LABWC_CONFIGURED_ENVIRONMENT_NAMES"):return false
  let literal = @["/opt/future app","literal; $HOME","", "%U"]
  let ordinary=recipe("electron",literal,fields)
  if ordinary[ordinary.len-literal.len..^1]!=literal or "--property=PrivateTmp=yes" notin ordinary or
      "--property=KillMode=control-group" notin ordinary or "--setenv=TOKEN" notin ordinary or
      "--wait" in ordinary or "--pipe" in ordinary:return false
  const unsetPrefix="--property=UnsetEnvironment="
  var unsetNames:seq[string]
  for arg in ordinary:
    if "fixture-private-value" in arg:return false
    if arg.startsWith(unsetPrefix):unsetNames=arg[unsetPrefix.len..^1].splitWhitespace()
  for fixedIndex in 0..<genericForbidden.len:
    let name = genericForbidden[fixedIndex]
    if unsetNames.count(name)!=1:return false
  if unsetNames.count("LABWC_PID")!=1:return false
  for name in ["DISPLAY","XAUTHORITY","WAYLAND_SOCKET","WLR_XWAYLAND","XWAYLAND",
               "XWAYLAND_FUTURE","GTK_THEME","PYTHONPATH","BASH_ENV","NODE_OPTIONS",
               "LABWC_PID",nativeMarker,compatibilityMarker,bitwardenMarker]:
    var altered=fields
    altered[name]="foreign"
    var refused=false
    try:discard recipe("electron",literal,altered)
    except ValueError:refused=true
    if not refused:return false
  var tweaksFields=fields
  tweaksFields["LABWC_PID"]="4567"
  let tweaks=recipe("wayland",@[genericTweaks],tweaksFields)
  if "--setenv=LABWC_PID" notin tweaks:return false
  for arg in tweaks:
    if arg.startsWith(unsetPrefix) and
        "LABWC_PID" in arg[unsetPrefix.len..^1].splitWhitespace():return false
  for fixedIndex in 0..<genericTerminals.len:
    let path = genericTerminals[fixedIndex]
    let argv=recipe("wayland",@[path],fields,waited=true)
    for expected in ["--wait","--property=PrivateUsers=no","--property=ProtectProc=default",
                     "--property=Requisite=labwc-session.target"]:
      if expected notin argv:return false
    if ("--property=KillMode=mixed" in argv)!=(path==genericFoot):return false
  let footArgs= @[genericFoot,"-e","__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/nmtui"]
  if "--property=SuccessExitStatus=1" notin recipe("wayland",footArgs,fields) or
      "--property=SuccessExitStatus=1" in recipe("wayland",footArgs & @["extra"],fields):return false
  let debugArgs= @[genericFoot,"-e","__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session","view",repeat('b',24)]
  if "--property=SuccessExitStatus=2" notin recipe("wayland",debugArgs,fields):return false
  if "--property=SuccessExitStatus=3" notin recipe("wayland",@[genericAppearance],fields):return false
  for fixedIndex in 0..<genericCapture.len:
    let path = genericCapture[fixedIndex]
    let argv=recipe("wayland",@[path,"-D"],fields)
    if "--property=PrivateNetwork=no" notin argv or "--property=PrivateMounts=no" notin argv or
        "--property=PrivateUsers=no" notin argv:return false
  fields["GDK_DEBUG"]="nogl"
  fields["GIO_USE_VFS"]="gvfs"
  fields["GIO_USE_VOLUME_MONITOR"]="GProxyVolumeMonitorLabwc"
  let thunar=recipe("wayland",@["__INSTALLER_PATH_DIR_USR__/bin/thunar"],fields)
  if "--property=Requires=labwc-gvfs-volume-monitor.service thunar.service" notin thunar:return false
  fields["TMPDIR"]=runtime & "/labwc-focuswriter-tmp"
  if "--property=RuntimeDirectoryPreserve=yes" notin recipe("wayland",@["__INSTALLER_PATH_DIR_USR__/bin/focuswriter"],fields):return false
  fields["LABWC_WAYBAR_STATE_BUTTON"]="cpu"
  fields["LABWC_WAYBAR_ACTION_ID"]=identity
  fields["LABWC_TERMINAL_TITLE"]="Labwc-CPU-aaaaaaaa"
  let cpuArgs= @[genericFoot,"--title","Labwc-CPU-aaaaaaaa","-e","__INSTALLER_PATH_DIR_USR_BIN__/env",
    "XDG_CONFIG_HOME=" & home & "/.config/btop/profiles/cpu","btop"]
  let cpu=recipe("wayland",cpuArgs,fields)
  for expected in ["--property=SuccessExitStatus=1","--property=PartOf=labwc-session.target waybar.service",
      "--property=ExecStartPre=" & genericState & " start cpu " & identity,
      "--property=ExecStopPost=" & genericState & " cleanup cpu " & identity]:
    if expected notin cpu:return false
  let unrelated=recipe("wayland",cpuArgs & @["extra"],fields)
  if "--property=SuccessExitStatus=1" in unrelated or
      "--property=PartOf=labwc-session.target waybar.service" in unrelated:return false
  for fixedIndex in 0..<waybarHandoff.len:
    let name = waybarHandoff[fixedIndex]
    if "--setenv=" & name in cpu:return false
  fields["LABWC_WAYBAR_STATE_BUTTON"]="memory"
  fields["LABWC_TERMINAL_TITLE"]="Labwc-Memory-aaaaaaaa"
  let memoryArgs= @["__INSTALLER_PATH_DIR_USR__/bin/kitty","--title","Labwc-Memory-aaaaaaaa",
    "__INSTALLER_PATH_DIR_USR_BIN__/env","XDG_CONFIG_HOME=" & home & "/.config/btop/profiles/memory","btop"]
  let memory=recipe("wayland",memoryArgs,fields)
  for expected in ["--property=PartOf=labwc-session.target waybar.service",
      "--property=ExecStartPre=" & genericState & " start memory " & identity,
      "--property=ExecStopPost=" & genericState & " cleanup memory " & identity]:
    if expected notin memory:return false
  if "--property=SuccessExitStatus=1" in memory:return false
  fields["LABWC_WAYBAR_STATE_BUTTON"]="cpu"
  fields["LABWC_TERMINAL_TITLE"]="Labwc-CPU-aaaaaaaa"
  for (name,value) in [("LABWC_WAYBAR_ACTION_ID","bad"),("LD_PRELOAD","/foreign"),
                       (nativeMarker,"1"),("SYSTEMD_BUS_ADDRESS","/foreign")]:
    var altered=fields
    altered[name]=value
    var refused=false
    try:discard recipe("wayland",cpuArgs,altered)
    except ValueError:refused=true
    if not refused:return false
  true

proc dispatchSelfTest*(): bool =
  if not genericDispatchSelfTest():return false
  const suffix = "0123456789abcdef0123456789abcdef.service"
  const runtime = "/fixture/runtime"
  let genericNames = @["PATH","HOME","CUSTOM_TOKEN","LABWC_DEBUG_PROFILE","LABWC_SESSION_APP"]
  let genericExtra = @["--example","a b","$HOME",";false",""]
  for fixedIndex in 0..<applicationProfiles.len:
    let profile = applicationProfiles[fixedIndex]
    let app = profile.id
    let extra = if app == "help": @["--topic","start.help"] else: genericExtra
    let names = if app == "help": @["PATH","HOME","LABWC_SESSION_APP"] else: genericNames
    if profile.scope != scopeManaged:return false
    let unit = unitPrefix(app) & suffix
    let argv = buildSessionUnitArguments(app,"launch",unit,"/fixture/work",runtime,names,extra,false)
    for option in ["--slice=app.slice","--collect","--service-type=exec","--expand-environment=no",
      "--unit=" & unit,"--property=ExitType=main","--property=KillMode=control-group",
      "--property=TimeoutStopSec=20s","--property=SendSIGKILL=yes","--property=Restart=no",
      "--property=UMask=0077","--property=Requisite=labwc-session.target",
      "--property=ConditionPathExists=!" & runtime & "/labwc-session-closing",
      "--working-directory=/fixture/work","--setenv=LABWC_SESSION_APP=1"]:
      if option notin argv: return false
    if ("--setenv=CUSTOM_TOKEN" in argv) != (app != "help"): return false
    if argv[argv.len-extra.len..^1] != extra: return false
    if ("--pipe" in argv) != (app == "chatgpt") or ("--wait" in argv) != (app == "chatgpt"): return false
    if ("--property=StandardOutput=null" in argv) == (app == "chatgpt"): return false
    if ("--property=SuccessExitStatus=1" in argv) != (app == "microsoft-edge"): return false
    if ("--property=KillSignal=SIGINT" in argv) != (app == "qbittorrent"): return false
    if ("--property=MemorySwapMax=0" in argv) != (app == "tor-browser"): return false
    if ("--property=Wants=labwc-kwallet-portal.service" in argv) != (app == "tutanota"): return false
    if ("--property=Requires=labwc-kwallet-portal.service" in argv) != (app == "bitwarden"): return false
    if app in ["tutanota","bitwarden"] and
        "--property=After=labwc-session.target labwc-kwallet-portal.service" notin argv: return false
    let boundary = argv.find("--")
    if boundary < 0: return false
    if app == "chatgpt":
      if argv[boundary+1..boundary+2] != @[chatgptEntry,"launch"]: return false
    elif app == "help":
      if argv[boundary+1..boundary+7] != @[logger,"labwc-help","--",dispatcher,
          "--help-reentry","launch","--"]: return false
      if managedEntry in argv: return false
    elif argv[boundary+1] != logger or
        argv[boundary+4..boundary+8] != @[managedEntry,"--session-reentry",
          "--application=" & app,"--mode=launch","--"]: return false
    if ("--setenv=" & compatibilityMarker & "=1") in argv: return false
    if (("--setenv=" & bitwardenMarker & "=1") in argv) != (app == "bitwarden"): return false
    if (("--setenv=" & nativeMarker & "=1") in argv) != (app != "bitwarden"): return false
    for value in argv:
      if value.startsWith("--property=UnsetEnvironment="):
        if menuMarker notin value or "GTK_DEBUG" notin value: return false
        if ("LABWC_DEBUG_PROFILE" in value) != (app == "help"): return false
        if app == "help":
          for name in ["LD_PRELOAD","LD_LIBRARY_PATH","LABWC_DEBUG_SESSION","GTK_PATH"]:
            if name notin value: return false
    if app == "help":
      var unsafeEnvironment = false
      try: discard buildSessionUnitArguments(app,"auto",unit,"/fixture/work",runtime,
        @["LABWC_DEBUG_SESSION"],[],false)
      except ValueError: unsafeEnvironment = true
      if not unsafeEnvironment: return false
      # Mirror the test-only public wrapper/GUI contract matrix at the
      # installed dispatcher boundary. Only public CLI handles local options.
      let good = [newSeq[string](), @["--topic","desktop.labwc"],
        @["--topic","a.b-c.d9.e"], @["--topic","a." & repeat('x',98)]]
      let bad = [@["--topic","a." & repeat('x',99)], @["--topic",""],
        @["--topic","one"], @["--topic","a..b"], @["--topic",".a.b"],
        @["--topic","a.b."], @["--topic","a.B"], @["--topic","a.7b"],
        @["--topic","a.b.c.d.e"], @["--topic","a.b\n"], @["--topic","a.b/c"],
        @["--topic","a.\xC3\xA4"], @["--topic","a.b;c"], @["--topic","../a"],
        @["--topic","a.b","extra"], @["--topic"], @["--topic=a.b"],
        @["--unknown"], @["--help"], @["--version"], @["--verify-installed-library"],
        @["--topic","a.b\0"]]
      for helpMode in ["auto","launch","intel","nvidia"]:
        for request in good:
          if not validManagedRequest(helpMode,request): return false
        for request in bad:
          if validManagedRequest(helpMode,request): return false
      for badMode in ["temporary","pure-privacy","unexpected"]:
        for request in good:
          if validManagedRequest(badMode,request): return false
      var refused = false
      try: discard buildSessionUnitArguments(app,"auto",unit,"/fixture/work",runtime,names,[],true)
      except ValueError: refused = true
      if not refused: return false
    else:
      let waited = buildSessionUnitArguments(app,"auto",unit,"/fixture/work",runtime,names,[],true)
      if "--wait" notin waited: return false
  let configured = TransientPreferences(cpuWeight:80,ioWeight:120,niceEncoded:4,
    timeoutStartSec:45,timeoutStopSec:9,memoryMaxBytes:134217728'u64,tasksMax:512'u32,
    arguments: @["--example","two words"])
  let breakNonce = "0123456789abcdef0123456789abcdef"
  let breakArgv = buildSessionUnitArguments("calix","auto",unitPrefix("calix") & breakNonce & ".service",
    "/fixture/work",runtime,@["HOME"],[],false,configured,breakNonce)
  for option in ["--property=CPUWeight=80","--property=IOWeight=120","--property=Nice=3",
      "--property=MemoryMax=134217728","--property=TasksMax=512","--property=TimeoutStartSec=45s",
      "--property=TimeoutStopSec=9s","--property=ExitType=cgroup","--no-block",
      "--property=Requisite=labwc-session.target " & tomatUnit,
      "--property=PartOf=labwc-session.target " & tomatUnit,
      "--description=Tomat break application " & breakNonce & " calix"]:
    if option notin breakArgv: return false
  if breakArgv[^2..^1] != configured.arguments: return false
  let defaultIo = TransientPreferences(ioWeight:0,ioWeightExplicit:true)
  let defaultIoArgv = buildSessionUnitArguments("calix","auto",unitPrefix("calix") & breakNonce & ".service",
    "/fixture/work",runtime,@["HOME"],[],false,defaultIo,breakNonce)
  if "--property=IOWeight=" in defaultIoArgv.join(" "): return false
  let torBreak = buildSessionUnitArguments("tor-browser","auto",unitPrefix("tor-browser") & breakNonce & ".service",
    "/fixture/work",runtime,@["HOME"],[],false,TransientPreferences(),breakNonce)
  if "--property=MemorySwapMax=0" notin torBreak or "--property=LimitCORE=0" notin torBreak: return false
  let chatBreak = buildSessionUnitArguments("chatgpt","auto",unitPrefix("chatgpt") & breakNonce & ".service",
    "/fixture/work",runtime,@["HOME"],[],false,TransientPreferences(),breakNonce)
  if "--wait" in chatBreak or "--pipe" in chatBreak or chatgptEntry notin chatBreak: return false
  if not validTomatCgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/" & tomatUnit & "\n",1000) or
      validTomatCgroup("0::/user.slice/user-1001.slice/user@1001.service/app.slice/" & tomatUnit & "\n",1000): return false
  if admittedHelpDisplay("", "wayland-7") != "wayland-7" or
      admittedHelpDisplay("wayland-7", "wayland-7") != "wayland-7": return false
  for (requested, active) in [("wayland-0","wayland-7"), ("bus","wayland-7"),
      ("",""), ("","bus"), ("","wayland-"), ("","../wayland-7")]:
    var refused = false
    try: discard admittedHelpDisplay(requested,active)
    except ValueError: refused = true
    if not refused: return false
  let account = DesktopAccount(uid: 1000, gid: 1000, name: "fixture",
    home: "/home/fixture", runtime: runtime)
  var source = {"WAYLAND_DISPLAY":"wayland-7","XDG_ACTIVATION_TOKEN":"opaque-token",
    "PATH":"/untrusted","LABWC_SESSION_OWNER":"greeter"}.toTable
  let fixtureRev = repeat('b', 64)
  let packet = "LABWC_NATIVE_ENVIRONMENT_V4=help:intel:" & fixtureRev & "\0" &
    "WAYLAND_DISPLAY=wayland-7\0GTK_A11Y=atspi\0NO_AT_BRIDGE=1\0LABWC_DEBUG_SESSION=old\0"
  let helpEnv = helpBaseEnvironment(packet)
  if helpEnv.mode != "intel" or helpEnv.policyRevision != fixtureRev or
      helpEnv.fields["GTK_A11Y"] != "none" or
      helpEnv.fields["GSK_RENDERER"] != "cairo" or
      helpEnv.fields["GDK_DISABLE"] != "gl,vulkan,dmabuf" or "NO_AT_BRIDGE" in helpEnv.fields or
      "LABWC_DEBUG_SESSION" in helpEnv.fields:
    return false
  for badPacket in [packet & "LD_PRELOAD=/foreign\0", packet & "WAYLAND_DISPLAY=wayland-8\0",
      packet.replace("help:intel","filen:intel"), packet.replace("help:intel","help:temporary"),
      packet[0..^2]]:
    var rejected = false
    try: discard helpBaseEnvironment(badPacket)
    except ValueError: rejected = true
    if not rejected: return false
  var helpSource = source
  helpSource["LABWC_DEBUG_SESSION"] = repeat('a',24)
  if "LABWC_DEBUG_SESSION" in dispatchEnvironmentFields("help",account,helpSource): return false
  let ordinary = dispatchEnvironmentFields("filen",account,source)
  for (name,value) in [("HOME",account.home),("USER",account.name),("LOGNAME",account.name),
    ("XDG_RUNTIME_DIR",runtime),("DBUS_SESSION_BUS_ADDRESS","unix:path=" & runtime & "/bus"),
    ("PATH",applicationPath),("LABWC_SESSION_OWNER","desktop"),("LABWC_SESSION_APP","1"),
    ("XDG_ACTIVATION_TOKEN","opaque-token"),("SYSTEMD_COLORS","0")]:
    if ordinary.getOrDefault(name) != value: return false
  for (name,value) in [("HOME","/foreign"),("DBUS_SESSION_BUS_ADDRESS","unix:path=/foreign"),
    ("WAYLAND_DISPLAY","bus"),("WAYLAND_DISPLAY","../foreign"),("XDG_ACTIVATION_TOKEN","bad\nvalue"),
    ("LD_PRELOAD","/foreign"),("SYSTEMD_BUS_ADDRESS","/foreign"),(nativeMarker,"1")]:
    var altered = source
    altered[name] = value
    var rejected = false
    try: discard dispatchEnvironmentFields("filen",account,altered)
    except ValueError: rejected = true
    if not rejected: return false
  for app in ["bitwarden"]:
    var terminalSource = source
    terminalSource["HTTP_PROXY"] = "http://127.0.0.1:8080"
    let bw = dispatchEnvironmentFields(app, account, terminalSource)
    if bw["WAYLAND_DISPLAY"] != "wayland-7" or
        bw["DBUS_SESSION_BUS_ADDRESS"] != "unix:path=" & runtime & "/bus" or
        bw.hasKey("HTTP_PROXY"):
      return false
  for app in ["future-app","fixture-app"]:
    var rejected=false
    try:discard buildSessionUnitArguments(app,"launch","labwc-compat-" & app & "-" & suffix,
      "/fixture/work",runtime,[],[],false)
    except ValueError:rejected=true
    if not rejected:return false
    let nativeUnit="labwc-native-" & app & "-" & suffix
    discard buildSessionUnitArguments(app,"launch",nativeUnit,
      "/fixture/work",runtime,[],[],false)
    discard dispatchEnvironmentFields(app,account,source)
  var devops = source
  devops["DEVOPS_DE_ACTIVE"] = "1"
  devops["DEVOPS_DE_ENVIRONMENT_READY"] = "1"
  devops["CUSTOM_TOKEN"] = "fixture-secret"
  let chat = dispatchEnvironmentFields("chatgpt",account,devops)
  if chat.hasKey("CUSTOM_TOKEN") or chat["PATH"] != applicationPath:return false
  let future = buildSessionUnitArguments("future-native-app","launch",
    "labwc-native-future-native-app-" & suffix,"/fixture/work",runtime,[],genericExtra,false)
  if "--property=KillMode=control-group" notin future: return false
  for invalid in ["../other","-app","bitwarden"]:
    var rejected = false
    try: discard buildSessionUnitArguments(invalid,"launch","labwc-native-" & invalid & "-" & suffix,
      "/fixture/work",runtime,[],[],false)
    except ValueError: rejected = true
    if not rejected: return false
  for invalid in [@["PATH","PATH"],@["LD_PRELOAD=bad"],@[nativeMarker],@[menuMarker]]:
    var rejected = false
    try: discard buildSessionUnitArguments("filen","launch","labwc-native-filen-" & suffix,
      "/fixture/work",runtime,invalid,[],false)
    except ValueError: rejected = true
    if not rejected: return false
  true
