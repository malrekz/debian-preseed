## Read-only activation recovery. No socket enumeration, ambient bus,
## temporary manager-environment capture or session-management authority.
import std/[algorithm,os,sets,strutils,tables]
import native_session_account, native_app_capabilities, native_app_plan
import native_session_environment_contract, native_app_preferences, native_trusted_paths

func managerInput(name: string): bool =
  case name
  of "LABWC_SESSION_OWNER", "XDG_SESSION_TYPE", "XDG_RUNTIME_DIR", "WAYLAND_DISPLAY": true
  else: false

{.emit: """
#include <gio/gio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

/* Availability only: no opening, reading, mapping or execution of vendor
 * data. Follow packaged library symlinks but require system ownership and
 * the existing regular-file/readability contract on the resolved inode.
 * This is not a substitute for payload and sandbox admission. */
static int activation_runtime_file(const char *path,uid_t owner) {
    struct stat s;
    return !stat(path,&s) && S_ISREG(s.st_mode) && s.st_uid==owner &&
           !(s.st_mode&0022) && !access(path,R_OK);
}

/* Hard process deadline also covers NSS and D-Bus authentication. */
static int activation_arm(void) {
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigset_t mask;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM,&action,NULL) ||
        sigemptyset(&mask) || sigaddset(&mask,SIGALRM) ||
        sigprocmask(SIG_UNBLOCK,&mask,NULL)) return -1;
    alarm(15);
    return 0;
}
static GVariant *activation_call(GDBusConnection *bus,const char *path,
        const char *interface,const char *method,GVariant *arguments,
        const GVariantType *type,gint64 deadline) {
    gint64 remaining=deadline-g_get_monotonic_time();
    if(remaining<=0) {
        if(arguments)g_variant_unref(g_variant_ref_sink(arguments));
        return NULL;
    }
    return g_dbus_connection_call_sync(bus,"org.freedesktop.systemd1",path,
        interface,method,arguments,type,G_DBUS_CALL_FLAGS_NO_AUTO_START,
        (gint)((remaining+999)/1000),NULL,NULL);
}
static GVariant *activation_property(GDBusConnection *bus,const char *path,
        const char *interface,const char *property,gint64 deadline) {
    GVariant *reply=activation_call(bus,path,"org.freedesktop.DBus.Properties",
        "Get",g_variant_new("(ss)",interface,property),G_VARIANT_TYPE("(v)"),deadline);
    if(!reply)return NULL;
    GVariant *box=g_variant_get_child_value(reply,0);
    GVariant *value=g_variant_get_variant(box);
    g_variant_unref(box);
    g_variant_unref(reply);
    return value;
}
static int activation_active(GDBusConnection *bus,const char *unit,gint64 deadline) {
    GVariant *reply=activation_call(bus,"/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager","GetUnit",
        g_variant_new("(s)",unit),G_VARIANT_TYPE("(o)"),deadline);
    if(!reply)return 0;
    const char *path;
    g_variant_get(reply,"(&o)",&path);
    int ok=0;
    if(g_str_has_prefix(path,"/org/freedesktop/systemd1/unit/")) {
        GVariant *value=activation_property(bus,path,"org.freedesktop.systemd1.Unit",
                                           "ActiveState",deadline);
        if(value) {
            ok=g_variant_is_of_type(value,G_VARIANT_TYPE_STRING)&&
               !strcmp(g_variant_get_string(value,NULL),"active");
            g_variant_unref(value);
        }
    }
    g_variant_unref(reply);
    return ok;
}
static int activation_read(const char *address,char *out,size_t cap) {
    gint64 deadline=g_get_monotonic_time()+14000000;
    GDBusConnection *bus=g_dbus_connection_new_for_address_sync(address,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,NULL,NULL,NULL);
    if(!bus)return -1;
    g_dbus_connection_set_exit_on_close(bus,FALSE);
    int result=-1;
    GVariant *value=NULL;
    value=activation_property(bus,"/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager","Environment",deadline);
    if(!value||!g_variant_is_of_type(value,G_VARIANT_TYPE_STRING_ARRAY)||
       g_variant_get_size(value)>65536||g_variant_n_children(value)>4096)goto done;
    const char *keys[]={"LABWC_SESSION_OWNER","XDG_SESSION_TYPE",
                        "XDG_RUNTIME_DIR","WAYLAND_DISPLAY"};
    GVariantIter iter;
    const char *entry;
    size_t written=0;
    unsigned seen=0;
    g_variant_iter_init(&iter,value);
    while(g_variant_iter_next(&iter,"&s",&entry)) {
        for(size_t i=0;i<sizeof(keys)/sizeof(keys[0]);i++) {
            size_t keylen=strlen(keys[i]);
            if(strncmp(entry,keys[i],keylen)||entry[keylen]!='=')continue;
            if(seen&(1u<<i))goto done;
            seen|=1u<<i;
            size_t len=strlen(entry);
            if(len>=cap-written)goto done;
            memcpy(out+written,entry,len+1);
            written+=len+1;
        }
    }
    if(!(seen & (1u << 3)) || g_dbus_connection_is_closed(bus))goto done;
    result=(int)written;
done:
    if(value)g_variant_unref(value);
    g_object_unref(bus);
    return result;
}
""".}
proc armRaw():cint {.importc:"activation_arm",nodecl.}
proc runtimeFileRaw(path:cstring; owner:uint32):cint
  {.importc:"activation_runtime_file",nodecl.}
proc readRaw(address:cstring; output:pointer; cap:csize_t):cint
  {.importc:"activation_read",nodecl.}


proc reject(reason = "active Labwc session discovery rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc activationDisplay*(records:openArray[string]; runtime:string):string =
  var fields=initTable[string,string]()
  var bytes=0
  if records.len>4096:reject("too many activation environment entries")
  for record in records:
    bytes+=record.len+1
    if bytes>65536 or '\0' in record:reject("invalid activation environment entry")
    let equal=record.find('=')
    if equal<=0:continue
    let name=record[0..<equal]
    if not managerInput(name):continue
    if fields.hasKey(name):reject("duplicate activation environment entry")
    let value=record[equal+1..^1]
    if value.len notin 1..4096:reject("invalid activation environment value length")
    for ch in value:
      if ord(ch)<32 or ord(ch)==127:reject("control character in activation environment")
    fields[name]=value
  if fields.hasKey("LABWC_SESSION_OWNER") and fields["LABWC_SESSION_OWNER"] != "desktop":
    reject("unexpected LABWC_SESSION_OWNER in activation environment")
  if fields.hasKey("XDG_SESSION_TYPE") and fields["XDG_SESSION_TYPE"] != "wayland":
    reject("unexpected XDG_SESSION_TYPE in activation environment")
  if fields.hasKey("XDG_RUNTIME_DIR") and fields["XDG_RUNTIME_DIR"] != runtime:
    reject("mismatched XDG_RUNTIME_DIR in activation environment")
  result=fields.getOrDefault("WAYLAND_DISPLAY")
  if result=="bus" or not validRuntimeName(result):reject("invalid WAYLAND_DISPLAY")

proc recoverDisplayForAccount(account:DesktopAccount; address:string):string =
  let envDisplay = getEnv("WAYLAND_DISPLAY")
  if envDisplay.len > 0 and envDisplay != "bus" and validRuntimeName(envDisplay):
    try:
      discard runtimeSocket(account, envDisplay)
      assertSessionOpen(account)
      return envDisplay
    except CatchableError:
      discard
  var packet=newString(8192)
  let length=readRaw(address.cstring,addr packet[0],csize_t(packet.len))
  if length<=0 or int(length)>packet.len:reject("systemd user manager WAYLAND_DISPLAY recovery failed")
  packet.setLen(int(length))
  if packet[^1]!='\0':reject("unterminated activation environment packet")
  var fields=packet.split('\0')
  fields.setLen(fields.len-1)
  result=activationDisplay(fields,account.runtime)
  discard runtimeSocket(account,result)
  assertSessionOpen(account)

proc recoverActivationDisplay*(address:string):string =
  if armRaw()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  validateBusAddress(address,runtimeSocket(account,"bus"))
  recoverDisplayForAccount(account,address)

const genericPacketHeader = "LABWC_GENERIC_ENVIRONMENT_V1"
func genericOptional(name: string): bool =
  case name
  of "LANG", "LANGUAGE", "TZ", "TERM", "COLORTERM",
      "XDG_ACTIVATION_TOKEN", "QT_QPA_PLATFORMTHEME": true
  else: false

func genericLifecycle(name: string): bool =
  case name
  of "LABWC_WAYBAR_STATE_BUTTON", "LABWC_WAYBAR_ACTION_ID", "LABWC_TERMINAL_TITLE": true
  else: false

proc genericLocale(name:string):bool =
  if name.len notin 4..128 or not name.startsWith("LC_"):return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_'}:return false
  true

proc genericInput*(name:string):bool =
  genericOptional(name) or genericLifecycle(name) or
    name == "DBUS_SESSION_BUS_ADDRESS" or name == "WAYLAND_DISPLAY" or genericLocale(name)

proc genericEnvironment(account:DesktopAccount; source:Table[string,string];
                        address,display:string):string =
  ## One canonical generic session packet, without credentials or loader
  ## variables from the calling shell or manager. Socket paths and account
  ## identity are independently validated by the live preparation owner.
  if source.len>256 or display=="bus" or not validRuntimeName(display):reject()
  validateBusAddress(address,account.runtime & "/bus")
  var fields=initTable[string,string]()
  fields["LANG"]="C.UTF-8"
  for name,value in source:
    if not genericInput(name) or '\0' in value:reject()
    if genericOptional(name) or genericLocale(name):fields[name]=value
  let token=fields.getOrDefault("XDG_ACTIVATION_TOKEN")
  if token.len>4096:reject()
  for ch in token:
    if ord(ch)<32 or ord(ch)==127:reject()
  for (name,value) in [
      ("PATH",applicationPath),("HOME",account.home),("USER",account.name),
      ("LOGNAME",account.name),("XDG_RUNTIME_DIR",account.runtime),
      ("WAYLAND_DISPLAY",display),("DBUS_SESSION_BUS_ADDRESS",address),
      ("XDG_CONFIG_HOME",account.home & "/.config"),("XDG_CACHE_HOME",account.home & "/.cache"),
      ("XDG_DATA_HOME",account.home & "/.local/share"),("XDG_STATE_HOME",account.home & "/.local/state"),
      ("XDG_SESSION_TYPE","wayland"),("XDG_CURRENT_DESKTOP","labwc:wlroots"),
      ("XDG_SESSION_DESKTOP","labwc"),("LABWC_SESSION_OWNER","desktop"),
      ("SDL_VIDEODRIVER","wayland"),("SDL_VIDEO_DRIVER","wayland"),
      ("CLUTTER_BACKEND","wayland"),("ELECTRON_OZONE_PLATFORM_HINT","wayland")]:
    fields[name]=value
  let button=source.getOrDefault("LABWC_WAYBAR_STATE_BUTTON")
  let invocation=source.getOrDefault("LABWC_WAYBAR_ACTION_ID")
  if button.len>0 or invocation.len>0:
    if (button != "cpu" and button != "memory" and button != "storage") or invocation.len!=32:reject()
    for ch in invocation:
      if ch notin {'0'..'9','a'..'f'}:reject()
    fields["LABWC_WAYBAR_STATE_BUTTON"]=button
    fields["LABWC_WAYBAR_ACTION_ID"]=invocation
  let title=source.getOrDefault("LABWC_TERMINAL_TITLE")
  if title.len>0:
    if title.len>64:reject()
    for ch in title:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','.','-'}:reject()
    fields["LABWC_TERMINAL_TITLE"]=title
  if fields.len>256:reject()
  var names = newSeqOfCap[string](fields.len)
  for name in fields.keys: names.add(name)
  names.sort()
  result = newStringOfCap(2048)
  result.add(genericPacketHeader)
  result.add('\0')
  for name in names:
    let value = fields[name]
    if name.len+value.len+1>131071 or result.len+name.len+value.len+2>512*1024: reject()
    result.add(name)
    result.add('=')
    result.add(value)
    result.add('\0')

proc prepareGenericEnvironment*():string =
  # Arm one hard deadline across NSS, filesystem identity and any read-only
  # manager recovery. Explicit display launches never query the user manager.
  if armRaw()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  var source=initTable[string,string]()
  for name,value in envPairs():
    if genericInput(name):
      if source.hasKey(name):reject()
      source[name]=value
  let bus=runtimeSocket(account,"bus")
  let raw=source.getOrDefault("DBUS_SESSION_BUS_ADDRESS")
  let address=if raw.len==0:"unix:path=" & bus else:raw.strip()
  validateBusAddress(address,bus)
  var display=source.getOrDefault("WAYLAND_DISPLAY")
  if display.len==0:
    display=recoverDisplayForAccount(account,address)
  else:
    if display=="bus":reject()
    discard runtimeSocket(account,display)
  result=genericEnvironment(account,source,address,display)
  assertSessionOpen(account)

proc validReentryApp(app:string):bool =
  if app.len notin 1..64 or app[0] notin {'a'..'z'}:return false
  for ch in app:
    if ch notin {'a'..'z','0'..'9','-'}:return false
  true

proc readDesktopDefaults():string =
  # The compositor's PrivateUsers namespace can translate the system uid.
  # Use the same trusted owner anchor as the application policy reader.
  readTrustedFile("__INSTALLER_PATH_DIR_USR__","__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf",65536)

proc readLaunchMode(requested:string; implicitDefault=false;
                    accelerationAllowed=true; fallbackReject=false;
                    disabledActions:set[LaunchMode]={}):string =
  resolveHardwareMode(readDesktopDefaults(),requested,implicitDefault,
    accelerationAllowed,fallbackReject,disabledActions)

proc launchModeFromName(name: string): LaunchMode =
  case name
  of "launch": modeLaunch
  of "intel": modeIntel
  of "nvidia": modeNvidia
  of "pure-privacy": modePurePrivacy
  of "temporary": modeTemporary
  else: modeAuto

proc readLaunchModeFor(preferences:ApplicationPreferences; requested:string;
                       implicitDefault=false; defaultRenderer="opengl"):string =
  let fallbackReject = preferences.fallbackRejectedFor(defaultRenderer, launchModeFromName(requested))
  readLaunchMode(requested,implicitDefault,preferences.accelerationAllowed(),
    fallbackReject,preferences.disabledActions)

const policyAnchor="__INSTALLER_PATH_DIR_USR__"
const policyRoot="__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"

proc genericLaunchMode*(preferences:ApplicationPreferences; requested:string):string =
  readLaunchModeFor(preferences,admittedGenericMode(preferences,requested,allowEnrolledProfile=true),requested=="auto")

proc genericLaunchMode*(requested,desktopId:string):string =
  genericLaunchMode(genericPreferences(policyAnchor,policyRoot,desktopId,allowEnrolledProfile=true),requested)

proc prepareGenericLaunch*(kind,requested:string; desktopId=""):string =
  ## Keep the environment, selected launch mode and cryptographic policy
  ## revision in one bounded response. Mode admission shares the deadline.
  if (kind != "electron" and kind != "wayland") or
      (requested != "auto" and requested != "launch" and requested != "intel" and
       requested != "nvidia" and requested != "temporary"):reject()
  let packet=prepareGenericEnvironment()
  if desktopId.len>0 and optionalApplicationFromDesktop(policyAnchor,policyRoot,desktopId).len!=0:reject()
  let preferences=genericPreferences(policyAnchor,policyRoot,desktopId,allowEnrolledProfile=true)
  let mode=genericLaunchMode(preferences,requested)
  if not validPolicyRevision(preferences.policyRevision):reject()
  "LABWC_GENERIC_LAUNCH_V2\0" & mode & '\0' & preferences.policyRevision & '\0' & packet

proc namedEnvironment*(account:DesktopAccount; source:Table[string,string];
                              profile:AppProfile; mode, policyRevision:string):string =
  ## Parse only our own base packet. Apply the compiled application fields
  ## before the caller's separately acquired dynamic DevOps exports.
  if not validPolicyRevision(policyRevision):reject()
  let base = baseApplicationEnvironment(account, source)
  var fields = initTable[string, string]()
  for record in split(base, '\0'):
    if record.len == 0: continue
    let eq = record.find('=')
    if eq <= 0: reject()
    let key = record[0..<eq]
    if fields.hasKeyOrPut(key, record[eq+1..^1]): reject()
  for entry in profile.initialEnvironment:
    fields[entry.name]=entry.value
  if profile.databaseDirectory.len>0:
    let state=managedDatabasePath(account,profile.databaseDirectory,"__INSTALLER_PATH_DIR_POOL__")
    fields["DEVOPS_DATABASE_HOME"]="__INSTALLER_PATH_DIR_POOL__/db/" & account.name
    fields["XDG_CACHE_HOME"] = state & "/cache"
    fields["XDG_CONFIG_HOME"] = state & "/config"
    fields["XDG_DATA_HOME"] = state & "/data"
    fields["XDG_STATE_HOME"] = state & "/state"
    if profile.id=="qoredb":fields["QOREDB_CONFIG_DIR"]=state & "/config"
  result="LABWC_NATIVE_ENVIRONMENT_V4=" & profile.id & ":" & mode & ":" & policyRevision & '\0'
  var names:seq[string]
  for name in fields.keys:names.add(name)
  names.sort()
  for name in names:appendEnvironment(result,name,fields[name])
  # Keep the final static policy separate: ChatGPT's admitted dynamic DevOps
  # environment must be inserted before these fields, not override them.
  let effectiveMode=case mode
    of "pure-privacy":"launch"
    of "temporary":"intel"
    of "launch","intel","nvidia":mode
    else:raise newException(ValueError,"invalid application environment mode")
  result.add("LABWC_NATIVE_FINAL_ENVIRONMENT_V4\0")
  for entry in fixedLateEnvironment(profile.id,effectiveMode):
    appendEnvironment(result,entry.name,entry.value)

proc admitRequiredRuntimeFiles[T](profile:AppProfile; context:var T;
    usable:proc(path:string; context:var T):bool {.nimcall.}) =
  # Pass the caller's context explicitly. The admission path needs no
  # heap-allocated closure or captured environment. Fixtures use the same
  # fail-closed loop without touching the actual filesystem.
  for path in profile.requiredRuntimeFiles:
    if not usable(path,context):reject()

proc prepareSessionReentry*(app,requested:string):string =
  if not validReentryApp(app):reject()
  if app == "help" and (requested != "auto" and requested != "launch" and requested != "intel" and requested != "nvidia"):reject()
  let profile=profileFor(scopeManaged,app)
  if armRaw()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  requireManagedSession(app)
  # Resolve preferences only in the admitted service, after user-namespace
  # reentry and cgroup/account validation. Explicit CLI mode still wins.
  # The hardware defaults remain the authoritative availability check.
  let preferences = applicationPreferences("__INSTALLER_PATH_DIR_USR__",
    "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",app)
  if not validPolicyRevision(preferences.policyRevision):reject()
  let selected = admittedMode(preferences,profile,requested)
  let mode=readLaunchModeFor(preferences,selected,requested=="auto",profile.defaultRenderer)
  if profile.requiredRuntimeFiles.len>0:
    var owner=systemOwnerUid("__INSTALLER_PATH_DIR_USR__")
    if owner!=0'u32:reject()
    admitRequiredRuntimeFiles(profile,owner,
      proc(path:string; uid:var uint32):bool {.nimcall.} =
        runtimeFileRaw(path.cstring,uid)!=0)
  var source=initTable[string,string]()
  for name,value in envPairs():
    if applicationEnvironmentInput(name):source[name]=value
  if app=="help":
    # Native Help consumes its existing independently scoped base contract.
    result="LABWC_NATIVE_ENVIRONMENT_V4=" & app & ":" & mode & ":" & preferences.policyRevision & '\0' &
      baseApplicationEnvironment(account,source)
  else:
    result=namedEnvironment(account,source,profile,mode,preferences.policyRevision)
  discard runtimeSocket(account,source.getOrDefault("WAYLAND_DISPLAY","wayland-0"))
  if source.getOrDefault("DBUS_SESSION_BUS_ADDRESS").len>0:
    discard runtimeSocket(account,"bus")
  assertSessionOpen(account)

proc resolveDesktopApplication*(desktopId: string): string =
  ## Read-only name resolution. The caller still enters the ordinary named
  ## dispatch, session reentry, credential and payload admission boundaries.
  if armRaw()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  result=applicationFromDesktop("__INSTALLER_PATH_DIR_USR__",
    "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",desktopId)
  requireProfile(scopeManaged,result)
  # Help has its own public executable, AppArmor domain and argument grammar.
  if result=="help":reject()
  assertSessionOpen(account)

proc resolveApplicationDesktop*(app: string): string =
  ## The generic bridge already matched an installed executable. Return a
  ## registered alias as data; normal desktop activation rechecks the map.
  if armRaw()!=0: reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  requireProfile(scopeManaged,app)
  if app=="help": reject()
  result=desktopFromApplication("__INSTALLER_PATH_DIR_USR__",
    "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",app)
  assertSessionOpen(account)

proc genericDesktopExecutable*(source:string):string =
  ## Direct executable token only; a publisher must leave more complex vendor
  ## Exec grammars alone. Arguments are expanded by the real desktop launcher.
  var main=false
  if source.len>65536 or '\0' in source:reject()
  var found=false
  var seen=initHashSet[string]()
  var kind=""
  var terminal=false
  var hidden=false
  for raw in source.splitLines():
    let line=raw.strip()
    if line.startsWith("["):
      if line=="[Desktop Entry]":
        if found:reject()
        found=true
        main=true
      else:main=false
    elif main and line.len>0 and line[0]!='#':
      let eq=line.find('=')
      if eq<=0:reject()
      let key=line[0..<eq].strip()
      let value=line[eq+1..^1].strip()
      if key in seen:reject()
      seen.incl(key)
      case key
      of "Type":kind=value
      of "Terminal","Hidden":
        if value notin ["true","false"]:reject()
        if key=="Terminal":terminal=value=="true"
        else:hidden=value=="true"
      of "Exec":
        let words=value.splitWhitespace()
        if words.len==0:reject()
        result=words[0]
      else:discard
  if not found or kind!="Application" or terminal or hidden or result.len notin 1..2048:reject()
  for ch in result:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.','/','+'}:reject()
  if result in ["env","sh","bash","dash","zsh","fish",".",".."] or
      extractFilename(result) in ["env","sh","bash","dash","zsh","fish","labwc-app"]:reject()
  if '/' in result:
    if not result.startsWith("/"):reject()
    for part in result[1..^1].split('/'):
      if part in ["",".",".."]:reject()

proc genericDesktopCommand*(desktopId:string):string =
  if not validDesktopId(desktopId):reject()
  # The expanded desktop reference is an ID, never a pathname to read.
  # Exact root vendor source only, not a user override or dock projection.
  requireDirectory("__INSTALLER_PATH_DIR_USR_SHARE__/applications",systemOwnerUid(policyAnchor))
  genericDesktopExecutable(readTrustedFile(policyAnchor,
    "__INSTALLER_PATH_DIR_USR_SHARE__/applications/" & desktopId,65536))

when defined(webappEnabled):
  {.emit: """
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int disc_webapp_registered(const char *home, const char *id, uint32_t uid) {
    struct open_how root_how = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                                 .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int hfd = (int)syscall(SYS_openat2, AT_FDCWD, home, &root_how, sizeof root_how);
    if (hfd < 0) return 0;
    struct open_how dhow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    int dfd = (int)syscall(SYS_openat2, hfd, ".config/labwc/web-apps/applications.d", &dhow, sizeof dhow);
    close(hfd);
    if (dfd < 0) return 0;
    char leaf[80];
    int n = snprintf(leaf, sizeof leaf, "%s.lua", id);
    if (n <= 0 || (size_t)n >= sizeof leaf) { close(dfd); return 0; }
    struct open_how fhow = { .flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    int fd = (int)syscall(SYS_openat2, dfd, leaf, &fhow, sizeof fhow);
    close(dfd);
    if (fd < 0) return 0;
    struct stat st;
    int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == uid &&
              (st.st_mode & 0077) == 0 && st.st_size > 0 && st.st_size <= 65536);
    close(fd);
    return ok;
}
""".}
  proc webappRegisteredRaw(home, id: cstring; uid: uint32): cint
    {.importc: "disc_webapp_registered", nodecl.}

proc resolveDesktopLaunch*(desktopId, action: string): string =
  ## Only a fixed desktop action vocabulary is accepted. The desktop entry
  ## is an identity selector, never executable, mount or network authority.
  if armRaw()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  # Intercept reserved local.webapp.* identities BEFORE vendor/generic discovery.
  # Malformed, unregistered, or disabled-target local.webapp.* MUST fail closed.
  if reservedWebAppDesktopId(desktopId):
    when defined(webappEnabled):
      if not desktopId.startsWith("local.webapp.") or not desktopId.endsWith(".desktop") or
          desktopId.len <= 21:
        reject()
      let appId = desktopId[13 .. ^9]
      if not validWebAppId(appId): reject()
      let (gpuMode, profileOverride) = case action
        of "Default", "Launch": ("auto", "default")
        of "TemporaryProfile": ("auto", "ephemeral")
        of "IntelAccelerated": ("intel", "default")
        of "NvidiaAccelerated": ("nvidia", "default")
        else: raise newException(ValueError, "invalid webapp desktop action")
      let preferences = applicationPreferences(policyAnchor, policyRoot, "webapp")
      let profile = webappFamilyProfile()
      let checkMode = if profileOverride == "ephemeral": "temporary" else: gpuMode
      discard admittedMode(preferences, profile, checkMode)
      if gpuMode in ["intel", "nvidia"]:
        discard readLaunchModeFor(preferences, gpuMode, false, profile.defaultRenderer)
      if webappRegisteredRaw(account.home.cstring, appId.cstring, account.uid) != 1:
        reject()
      assertSessionOpen(account)
      return "webapp\t" & appId & "\t" & gpuMode & "\t" & profileOverride & "\t" & preferences.policyRevision
    else:
      reject()
  let app=optionalApplicationFromDesktop(policyAnchor,policyRoot,desktopId)
  if app=="help":reject()
  var requested = case action
    of "Default": "auto"
    of "Launch": "launch"
    of "IntelAccelerated": "intel"
    of "NvidiaAccelerated": "nvidia"
    of "TemporaryProfile": "temporary"
    of "PurePrivacy": "pure-privacy"
    of "ANOM":
      if app!="tor-browser":reject()
      "pure-privacy"
    else: raise newException(ValueError,"invalid desktop action")
  if app.len==0:
    let executable=genericDesktopCommand(desktopId)
    if requested=="pure-privacy":reject()
    if requested!="auto":
      let genericPrefs=genericPreferences(policyAnchor,policyRoot,desktopId,allowEnrolledProfile=true)
      discard genericLaunchMode(genericPrefs,requested)
    assertSessionOpen(account)
    return "generic\t" & requested & "\t" & executable
  let profile=profileFor(scopeManaged,app)
  if requested=="pure-privacy" and not profile.purePrivacy:reject()
  # Admit explicit actions before service submission as well as at reentry.
  # A stale generated Actions list never authorizes a disabled action.
  let preferences=applicationPreferences(policyAnchor,policyRoot,app)
  if requested!="auto":
    discard readLaunchModeFor(preferences,admittedMode(preferences,profile,requested),false,profile.defaultRenderer)
  else:
    discard readLaunchModeFor(preferences,admittedMode(preferences,profile,"auto"),true,profile.defaultRenderer)
  assertSessionOpen(account)
  app & "\t" & requested

proc desktopActionPolicy*(apps: openArray[string]): string =
  ## Bounded read-only system/account desktop publication; no launch authority.
  if apps.len notin 1..64 or armRaw()!=0: reject()
  let hardwareDefaults = readDesktopDefaults()
  var available: set[LaunchMode]
  for mode in modeLaunch..modeTemporary:
    try:
      discard resolveHardwareMode(hardwareDefaults,modeNames[ord(mode)],strictProbe=true)
      available.incl(mode)
    except ValueError:
      discard
  if modeLaunch notin available: reject("launch mode unavailable in desktop.conf")
  var seen: seq[string]
  for app in apps:
    if not validApplicationId(app) or app in seen: reject("invalid or duplicate application id")
    seen.add(app)
    let profile = profileFor(scopeManaged,app)
    let preferences = publicationPreferences("__INSTALLER_PATH_DIR_USR__",
      "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",app)
    var actions: seq[string]
    let visible = visibleExplicitModes(preferences, profile) * available
    if modeLaunch in visible:
      try:
        discard resolveHardwareMode(hardwareDefaults, modeNames[ord(modeLaunch)], false,
          preferences.accelerationAllowed(), preferences.fallbackRejectedFor(profile.defaultRenderer, modeLaunch),
          preferences.disabledActions, strictProbe=true)
        actions.add(desktopActionNames[ord(modeLaunch) - 1])
      except ValueError:
        discard
    if preferences.normalActionEnabled():
      actions.add("Normal")
    for mode in [modeIntel, modeNvidia, modePurePrivacy, modeTemporary]:
      if mode notin visible: continue
      try:
        discard resolveHardwareMode(hardwareDefaults, modeNames[ord(mode)], false,
          preferences.accelerationAllowed(), preferences.fallbackRejectedFor(profile.defaultRenderer, mode),
          preferences.disabledActions, strictProbe=true)
        actions.add(desktopActionNames[ord(mode) - 1])
      except ValueError:
        discard
    result.add(app & '\t' & actions.join(";") & "\n")

proc desktopLauncherPolicy*(entries: openArray[string]): string =
  ## The publishers' fixed metadata must agree with the trusted Lua aliases.
  ## Named entries arrive as "desktop.id=app"; generic overlay desktop IDs
  ## arrive as bare "desktop.id" entries (defaulting to the two pinned Wayland
  ## IDs when no bare generic entries are supplied).
  if entries.len notin 1..512 or armRaw()!=0: reject()
  var seen,apps,genericIds: seq[string]
  var pairs: string
  for entry in entries:
    if '=' in entry:
      let fields = entry.split('=',maxsplit=1)
      if fields.len!=2 or not validDesktopId(fields[0]) or
          not validApplicationId(fields[1]) or fields[0] in seen: reject()
      seen.add(fields[0])
      requireProfile(scopeManaged,fields[1])
      if fields[1]=="help": reject()
      if fields[1] notin apps: apps.add(fields[1])
      pairs.add(fields[0] & '\t' & fields[1] & '\n')
    else:
      if not validDesktopId(entry) or entry in seen or entry in genericIds: reject()
      genericIds.add(entry)
  if pairs.len==0: reject()
  verifyPublicationMappings("__INSTALLER_PATH_DIR_USR__",
    "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",pairs)
  apps.sort()
  result=desktopActionPolicy(apps)
  let hardwareDefaults = readDesktopDefaults()
  if genericIds.len==0:
    genericIds = @["thunar.desktop","l3afpad.desktop","timeshift-gtk.desktop"]
  else:
    genericIds.sort()
  for desktop in genericIds:
    if optionalApplicationFromDesktop(policyAnchor,policyRoot,desktop,true).len!=0:reject()
    var actions:seq[string]
    try:
      let prefs=genericPreferences(policyAnchor,policyRoot,desktop,true,allowEnrolledProfile=true)
      try:
        discard resolveHardwareMode(hardwareDefaults,
          admittedGenericMode(prefs,modeNames[ord(modeLaunch)],allowEnrolledProfile=true),false,
          prefs.accelerationAllowed(),prefs.fallbackRejectedFor("opengl",modeLaunch),prefs.disabledActions,
          strictProbe=true)
        actions.add(desktopActionNames[ord(modeLaunch)-1])
      except ValueError:discard
      if prefs.normalActionEnabled():
        actions.add("Normal")
      for mode in [modeIntel,modeNvidia,modeTemporary]:
        try:
          discard resolveHardwareMode(hardwareDefaults,
            admittedGenericMode(prefs,modeNames[ord(mode)],allowEnrolledProfile=true),false,
            prefs.accelerationAllowed(),prefs.fallbackRejectedFor("opengl",mode),prefs.disabledActions,
            strictProbe=true)
          actions.add(desktopActionNames[ord(mode)-1])
        except ValueError:discard
    except ValueError, OSError:
      # Pinned entries must remain valid; isolate an invalid administrator
      # dynamic generic overlay so healthy desktop entries still reconcile
      # without stale bypass (launch-time admission still fails closed).
      if desktop in ["thunar.desktop","l3afpad.desktop","timeshift-gtk.desktop"]: raise
      actions = @[]
    result.add(desktop & '\t' & actions.join(";") & "\n")

proc prepareTorrentMode*(requested:string):string =
  ## Dedicated service policy, not a public launch authority. Recheck the
  ## requested action and exact cgroup after entering the host user service.
  if (requested != "auto" and requested != "launch" and requested != "intel" and requested != "nvidia") or armRaw()!=0: reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  requireManagedSession("qbittorrent")
  let profile=profileFor(scopeManaged,"qbittorrent")
  if profile.normalBackend!=backendDedicatedTorrent: reject()
  let preferences=applicationPreferences("__INSTALLER_PATH_DIR_USR__",
    "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps","qbittorrent")
  let mode=readLaunchModeFor(preferences,admittedMode(preferences,profile,requested),requested=="auto",profile.defaultRenderer)
  if (mode != "launch" and mode != "intel" and mode != "nvidia"): reject()
  var source=initTable[string,string]()
  for name,value in envPairs():
    if applicationEnvironmentInput(name): source[name]=value
  discard baseApplicationEnvironment(account,source)
  discard runtimeSocket(account,source.getOrDefault("WAYLAND_DISPLAY","wayland-0"))
  discard runtimeSocket(account,"bus")
  assertSessionOpen(account)
  mode

proc genericEnvironmentRejected(account: DesktopAccount;
                                source: Table[string, string];
                                address, display: string): bool =
  try:
    discard genericEnvironment(account, source, address, display)
  except ValueError:
    return true
  false

proc discoverySelfTest*():bool =
  if not preferencesSelfTest():return false
  let runtimeProfile=AppProfile(requiredRuntimeFiles: @["/fixture/one","/fixture/two"])
  var observed:seq[string]
  admitRequiredRuntimeFiles(runtimeProfile,observed,
    proc(path:string; paths:var seq[string]):bool {.nimcall.} =
      paths.add(path)
      true)
  if observed!=runtimeProfile.requiredRuntimeFiles:return false
  for missing in runtimeProfile.requiredRuntimeFiles:
    var missingPath = missing
    var refused=false
    try:
      admitRequiredRuntimeFiles(runtimeProfile,missingPath,
        proc(path:string; absent:var string):bool {.nimcall.} = path != absent)
    except ValueError:refused=true
    if not refused:return false
  var called = false
  admitRequiredRuntimeFiles(AppProfile(),called,
    proc(path:string; visited:var bool):bool {.nimcall.} =
      visited = true
      false)
  if called:return false
  let defaults="LABWC_INTEL_ACCELERATION_AVAILABLE='true'\n" &
    "LABWC_NVIDIA_ACCELERATION_AVAILABLE=false\n"
  let noGpuDefaults="LABWC_INTEL_ACCELERATION_AVAILABLE=false\n" &
    "LABWC_NVIDIA_ACCELERATION_AVAILABLE=false\n"
  if resolveHardwareMode(defaults,"auto")!="intel" or
      resolveHardwareMode(defaults,"temporary")!="temporary" or
      resolveHardwareMode(defaults,"pure-privacy")!="pure-privacy" or
      resolveHardwareMode(defaults,"launch")!="launch" or
      resolveHardwareMode(defaults,"nvidia")!="intel" or
      resolveHardwareMode(noGpuDefaults,"nvidia")!="launch" or
      resolveHardwareMode(noGpuDefaults,"intel",true)!="launch":return false
  for (data,mode) in [
      (defaults & "LABWC_INTEL_ACCELERATION_AVAILABLE=true\n","launch"),
      (defaults.replace("'true'","true false"),"auto"),
      (defaults.replace("'true'","'true"),"auto"),
      (defaults,"unknown"),(defaults & '\0',"auto")]:
    var refused=false
    try:discard resolveHardwareMode(data,mode)
    except ValueError:refused=true
    if not refused:return false
  for strictReject in [true, false]:
    var refused=false
    try:
      discard resolveHardwareMode(defaults, "nvidia", fallbackReject = not strictReject, strictProbe = strictReject)
    except ValueError: refused = true
    if not refused: return false
  if genericDesktopExecutable("[Desktop Entry]\nType=Application\nExec=/usr/bin/example %F\n")!="/usr/bin/example":return false
  for source in ["Exec=example", "[Desktop Entry]\nType=Application\nExec=env FOO=bar example",
      "[Desktop Entry]\nType=Application\nExec=../example", "[Desktop Entry]\nType=Application\nExec=example\nTerminal=true"]:
    var refused=false
    try:discard genericDesktopExecutable(source)
    except ValueError:refused=true
    if not refused:return false
  for app in ["bitwarden","chatgpt","tor-browser","future-app","retired-app-a","retired-app-b"]:
    if not validReentryApp(app):return false
  # A valid identity string is not a registered executable grant.
  for app in ["retired-app-a","retired-app-b","future-unregistered-app"]:
    var rejected=false
    try:requireProfile(scopeManaged,app)
    except ValueError:rejected=true
    if not rejected:return false
  for app in ["","../other","-app","a/b","a\n"]:
    if validReentryApp(app):return false
  let runtime="/fixture/runtime"
  let good = @["LABWC_SESSION_OWNER=desktop","XDG_SESSION_TYPE=wayland",
               "XDG_RUNTIME_DIR=" & runtime,"WAYLAND_DISPLAY=wayland-7",
               "UNRELATED=private fixture value"]
  if not accountSelfTest() or activationDisplay(good,runtime)!="wayland-7":return false
  let fixture = DesktopAccount(uid: 1000, gid: 1000, name: "fixture",
    home: "/home/fixture", runtime: runtime)
  var source = {"WAYLAND_DISPLAY": "wayland-7", "DBUS_SESSION_BUS_ADDRESS": "unix:path=" & runtime & "/bus",
                "DISPLAY": ":9", "LD_PRELOAD": "forbidden"}.toTable
  let packet=baseApplicationEnvironment(fixture,source)
  if ("WAYLAND_DISPLAY=wayland-7" & '\0') notin packet or
      ("DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus" & '\0') notin packet or
      "LD_PRELOAD=" in packet or "DISPLAY=:9" in packet:return false
  let fixtureRev = repeat('a', 64)
  let qore=profileFor(scopeManaged,"qoredb")
  let qorePacket=namedEnvironment(fixture,source,qore,"launch",fixtureRev)
  if not qorePacket.startsWith("LABWC_NATIVE_ENVIRONMENT_V4=qoredb:launch:" & fixtureRev & "\0") or
      ("QOREDB_CONFIG_DIR=__INSTALLER_PATH_DIR_POOL__/db/fixture/qoredb/config" & '\0') notin qorePacket or
      ("GTK_USE_PORTAL=1" & '\0') notin qorePacket:return false
  let agenda=namedEnvironment(fixture,source,profileFor(scopeManaged,"agenda"),"launch",fixtureRev)
  if "LD_PRELOAD=" notin agenda or "GSETTINGS_SCHEMA_DIR=" notin agenda or
      ("GSK_RENDERER=cairo" & '\0') notin agenda or
      ("GDK_DISABLE=vulkan,gl,egl" & '\0') notin agenda:return false
  let chromium=namedEnvironment(fixture,source,profileFor(scopeManaged,"chromium"),"nvidia",fixtureRev)
  if ("GBM_BACKEND=nvidia-drm" & '\0') notin chromium or
      ("QTWEBENGINE_CHROMIUM_FLAGS=--use-gl=angle --use-angle=gl" notin chromium) or
      "LD_PRELOAD=" in chromium:return false
  let temporary=namedEnvironment(fixture,source,profileFor(scopeManaged,"chromium"),"temporary",fixtureRev)
  if ("LIBVA_DRIVER_NAME=iHD" & '\0') notin temporary:return false
  var unsafeAccount=fixture
  unsafeAccount.name="../escape"
  var databaseRefused=false
  try:discard namedEnvironment(unsafeAccount,source,qore,"launch",fixtureRev)
  except ValueError:databaseRefused=true
  if not databaseRefused:return false
  let bus="unix:path=" & runtime & "/bus"
  let lifecycleId=repeat('a',32)
  let genericSource={"LC_MESSAGES":"sv_SE.UTF-8","LANGUAGE":"sv:en",
    "XDG_ACTIVATION_TOKEN":"fixture-token","LABWC_WAYBAR_STATE_BUTTON":"cpu",
    "LABWC_WAYBAR_ACTION_ID":lifecycleId,"LABWC_TERMINAL_TITLE":"Labwc-CPU-aaaaaaaa"}.toTable
  let generic=genericEnvironment(fixture,genericSource,bus,"wayland-7")
  for expected in [genericPacketHeader,"HOME=/home/fixture","LANG=C.UTF-8",
      "LC_MESSAGES=sv_SE.UTF-8","LANGUAGE=sv:en","XDG_ACTIVATION_TOKEN=fixture-token",
      "LABWC_WAYBAR_STATE_BUTTON=cpu","LABWC_WAYBAR_ACTION_ID=" & lifecycleId,
      "LABWC_TERMINAL_TITLE=Labwc-CPU-aaaaaaaa","WAYLAND_DISPLAY=wayland-7",
      "DBUS_SESSION_BUS_ADDRESS=" & bus]:
    if expected & '\0' notin generic:return false
  if genericInput("LD_PRELOAD") or genericInput("HOME") or genericInput("LC_BAD;NAME"):return false
  # Reuse a single table in these negative tests. Literal toTable arrays
  # previously triggered const-pointer diagnostics in Nim's C backend.
  var bad = initTable[string, string]()
  bad["LABWC_WAYBAR_STATE_BUTTON"] = "cpu"
  if not genericEnvironmentRejected(fixture, bad, bus, "wayland-7"):return false
  bad["LABWC_WAYBAR_STATE_BUTTON"] = "power"
  bad["LABWC_WAYBAR_ACTION_ID"] = lifecycleId
  if not genericEnvironmentRejected(fixture, bad, bus, "wayland-7"):return false
  bad.clear()
  bad["LABWC_TERMINAL_TITLE"] = "bad;title"
  if not genericEnvironmentRejected(fixture, bad, bus, "wayland-7"):return false
  bad.clear()
  bad["XDG_ACTIVATION_TOKEN"] = repeat('a',4097)
  if not genericEnvironmentRejected(fixture, bad, bus, "wayland-7"):return false
  bad.clear()
  bad["LD_PRELOAD"] = "injection"
  if not genericEnvironmentRejected(fixture, bad, bus, "wayland-7"):return false
  for invalid in [good[0..2],good & @["WAYLAND_DISPLAY=wayland-0"],
                  good & @["XDG_RUNTIME_DIR=/foreign"],good & @["OTHER=" & repeat('x',65536)],
                  @["LABWC_SESSION_OWNER=greeter"] & good[1..^1],
                  good[0..2] & @["WAYLAND_DISPLAY=../wayland-7"],
                  good[0..2] & @["WAYLAND_DISPLAY=bus"]]:
    var rejected=false
    try:discard activationDisplay(invalid,runtime)
    except ValueError:rejected=true
    if not rejected:return false
  true
