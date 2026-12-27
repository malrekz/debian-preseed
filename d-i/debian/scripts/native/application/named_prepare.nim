## Named application preparation in the unified launcher. The private
## service marker is a loop guard; kernel cgroup and confined discovery
## independently admit the account, mode, environment and runtime files.
import std/[algorithm, json, os, posix, strutils, tables]
import native_app_capabilities, native_app_plan, native_session_account, native_session_environment_contract
import native_session_dispatch, native_session_discovery, native_generic_prepare, native_credential_gate
import native_child_process, native_sandbox_process
import native_process, native_descriptors, native_gpu_selection
import native_diagnostic_records, native_app_preferences, native_trusted_paths

const
  anchor = "__INSTALLER_PATH_DIR_USR__"
  policyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  discovery = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover"
  gate = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  supervisor = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor"
  nativeMarker = "LABWC_NATIVE_APP_SESSION_UNIT"
  bitwardenMarker = "LABWC_MANAGED_APP_SESSION_UNIT"
  compatibilityMarker = "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT"
  modes = ["auto","launch","intel","nvidia","pure-privacy","temporary"]
  ordinary = ["launch","intel","nvidia"]
  baseRequired = ["PATH","USER","LOGNAME","SHELL","HOME","XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_DATA_HOME","XDG_STATE_HOME",
    "WAYLAND_DISPLAY","XDG_SESSION_TYPE","XDG_CURRENT_DESKTOP","XDG_SESSION_DESKTOP",
    "DESKTOP_SESSION","FONTCONFIG_FILE","FONTCONFIG_PATH","GTK_CSD","QT_QPA_PLATFORMTHEME",
    "QT_WAYLAND_DISABLE_WINDOWDECORATION","SDL_VIDEODRIVER","CLUTTER_BACKEND","GTK_A11Y","NO_AT_BRIDGE"]
  managedEnvironment = ["PATH=" & applicationPath,"LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC"]

type NamedRequest = object
  app, requested, policyRevision: string
  payload: seq[string]

proc reject(reason = "invalid native named preparation") {.noreturn.} =
  raise newException(ValueError, reason)

proc parseRequest(args:seq[string]):NamedRequest =
  if args.len<4 or args[0]!="--session-reentry" or
      not args[1].startsWith("--application=") or not args[2].startsWith("--mode="):reject()
  result.app=args[1][14..^1]
  result.requested=args[2][7..^1]
  if result.app.len notin 1..64 or result.requested notin modes:reject()
  for c in result.app:
    if c notin {'a'..'z','0'..'9','-'}:reject()
  var index=3
  if index<args.len and args[index].startsWith("--revision="):
    result.policyRevision=args[index][11..^1]
    if not validPolicyRevision(result.policyRevision):reject()
    inc index
  if index>=args.len or args[index]!="--":reject()
  result.payload=args[index+1..^1]

proc nativeNamedRequest*(args:seq[string]):bool =
  if args.len==0 or args[0]!="--session-reentry":return false
  let request=parseRequest(args)
  if request.app == "help":return false
  requireProfile(scopeManaged,request.app)
  true

proc decodePacket(raw:string; profile:AppProfile; requested:string):tuple[mode, policyRevision:string, fields:Table[string,string]] =
  if raw.len notin 1..(512*1024) or raw[^1]!='\0':reject()
  let records=raw[0..^2].split('\0')
  let prefix="LABWC_NATIVE_ENVIRONMENT_V4=" & profile.id & ":"
  if records.len<3 or records.len>513 or not records[0].startsWith(prefix):reject()
  let header=records[0][prefix.len..^1]
  let sep=header.find(':')
  if sep<=0:reject()
  result.mode=header[0..<sep]
  result.policyRevision=header[sep+1..^1]
  if not validPolicyRevision(result.policyRevision):reject()
  if result.mode notin ["launch","intel","nvidia","pure-privacy","temporary"] or
      (result.mode=="pure-privacy" and not profile.purePrivacy) or
      (requested!="auto" and result.mode!=requested):reject()
  let effective=case result.mode
    of "temporary":"intel"
    of "pure-privacy":"launch"
    else:result.mode
  var authored=initTable[string,string]()
  var final=initTable[string,string]()
  var receivedFinal=initTable[string,string]()
  for item in profile.initialEnvironment:authored[item.name]=item.value
  for item in fixedLateEnvironment(profile.id,effective):final[item.name]=item.value
  result.fields=initTable[string,string]()
  var boundary=false
  for record in records[1..^1]:
    if record=="LABWC_NATIVE_FINAL_ENVIRONMENT_V4":
      if boundary:reject()
      boundary=true
      continue
    let equal=record.find('=')
    if equal<=0 or record.len>131071:reject()
    let name=record[0..<equal]
    let value=record[equal+1..^1]
    if not validEnvironmentName(name):reject()
    if boundary:
      if receivedFinal.hasKey(name) or not final.hasKey(name) or final[name]!=value:reject()
      receivedFinal[name]=value
    else:
      if result.fields.hasKey(name) or not (name in baseRequired or applicationEnvironmentInput(name) or
          authored.hasKey(name) or (profile.databaseDirectory.len>0 and
          (name=="DEVOPS_DATABASE_HOME" or (profile.id=="qoredb" and name=="QOREDB_CONFIG_DIR")))):reject()
      result.fields[name]=value
  if not boundary or receivedFinal.len!=final.len:reject()
  for name in baseRequired:
    if not result.fields.hasKey(name):reject()
  for name,value in authored:
    if not result.fields.hasKey(name) or result.fields[name]!=value:reject()
  if result.fields["PATH"]!=applicationPath or result.fields["USER"]!=result.fields["LOGNAME"] or
      result.fields["XDG_SESSION_TYPE"]!="wayland":reject()
  for name,value in receivedFinal:result.fields[name]=value
  var removed:seq[string]
  for name in result.fields.keys:
    if name.startsWith("VK_") or name.startsWith("__VK_") or name.startsWith("MESA_VK_"):removed.add(name)
  for name in removed:result.fields.del(name)

{.emit: """
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
/* All path components below the trusted account HOME are opened without
 * following symlinks. Never chmod a parent or an unverified directory. */
static int named_agenda_state(const char *home,unsigned uid) {
  const char *parts[]={".local","share","agenda"};
  struct stat st; int rc=-1;
  int fd=open(home,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
  if(fd<0)return -1;
  if(fstat(fd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=uid)goto out;
  for(unsigned i=0;i<3;i++) {
    int next=openat(fd,parts[i],O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(next<0&&errno==ENOENT) {
      if(mkdirat(fd,parts[i],0700)&&errno!=EEXIST)goto out;
      next=openat(fd,parts[i],O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    }
    if(next<0)goto out;
    close(fd);fd=next;
    if(fstat(fd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=uid)goto out;
  }
  if(fchmod(fd,0700))goto out;
  rc=0;
out: close(fd);return rc;
}
""".}
proc agendaStateRaw(home:cstring; uid:cuint):cint {.importc:"named_agenda_state",nodecl.}

proc environmentVector(fields:Table[string,string]; deferLoader=false):seq[string] =
  for name,value in fields:
    if not validEnvironmentName(name) or '\0' in value or name.startsWith("LABWC_PAYLOAD_"):reject()
    if name.startsWith("LD_") and name notin ["LD_PRELOAD","LD_LIBRARY_PATH"]:reject()
    let key=if deferLoader and name in ["LD_PRELOAD","LD_LIBRARY_PATH"]:"LABWC_PAYLOAD_" & name else:name
    result.add(key & "=" & value)
  result.sort()

proc trustedInstalledExecutable(path:string):bool =
  # The compiled candidate itself is fixed; a packaged symlink is allowed
  # only when its resolved target is a trusted installed regular executable.
  try:
    result=trustedExecutable(expandFilename(path),0)
  except OSError:result=false

proc admittedExecutable(profile:AppProfile; mode:string):string =
  let candidates=if mode=="pure-privacy":profile.privacyCandidates else:profile.candidates
  let executable=if mode=="pure-privacy":profile.privacyExecutable else:profile.executable
  for candidate in candidates:
    # Preserve the ordered installed vendor selection, not an argv override.
    if fileExists(candidate) and access(candidate.cstring,X_OK)==0:
      if not trustedInstalledExecutable(candidate):reject()
      return candidate
  if not trustedInstalledExecutable(executable):reject()
  executable

proc namedBackend(profile:AppProfile; mode:string):string =
  if mode=="temporary":return "temporary"
  if mode=="pure-privacy":
    if not profile.purePrivacy:reject()
    return (if profile.normalBackend==backendRam:"ram" else:"privacy")
  if mode notin ordinary:reject()
  case profile.normalBackend
  of backendPersistent:"persistent"
  of backendRam:"ram"
  of backendDedicatedTorrent:"torrent"
  of backendDirect:"direct"
  else:reject()

proc projectSandboxEnvironment(profile:AppProfile; account:DesktopAccount; backend:string;
                               fields:var Table[string,string]) =
  # The trusted environment contract has already applied the compiled
  # renderer policy. Only project the private identity and shared TMPDIR.
  var inheritedNames: seq[string]
  for name in fields.keys:
    if name.startsWith("DBUS_") or inheritedNetworkProxy(name): inheritedNames.add(name)
  for name in inheritedNames: fields.del(name)
  if backend in ["ram","privacy"]:
    for (name,value) in [("USER","user"),("LOGNAME","user"),("HOME",privateHome),
        ("LANG","C.UTF-8"),("LC_ALL","C.UTF-8"),("TZ","UTC"),
        ("XDG_RUNTIME_DIR",account.runtime),("XDG_CONFIG_HOME",privateHome & "/.config"),
        ("XDG_CACHE_HOME",privateHome & "/.cache"),("XDG_DATA_HOME",privateHome & "/.local/share"),
        ("XDG_STATE_HOME",privateHome & "/.local/state"),("TMPDIR",privateHome & "/.tmp")]:
      fields[name]=value
    for field in fixedPrivateEnvironment():fields[field.name]=field.value
    fields.del("COLORTERM")
    var removed:seq[string]
    for name in fields.keys:
      if name.startsWith("VK_") or name.startsWith("__VK_") or name.startsWith("MESA_VK_"):removed.add(name)
    for name in removed:fields.del(name)
    if profile.id=="mullvad-browser":
      fields["MOZ_WEBRENDER"]="1"
      fields["MOZ_WEBRENDER_SOFTWARE"]="1"
      fields["MOZ_CRASHREPORTER_DISABLE"]="1"
  elif backend=="persistent":
    if profile.sharedTemp.len>0:fields["TMPDIR"]=account.runtime & "/" & profile.sharedTemp
    if profile.id=="chatgpt":
      fields["USER"]="developer"
      fields["LOGNAME"]="developer"
      fields.del("HOSTNAME")
      # Optional tool selectors are projected by the resource owner only
      # after the corresponding filesystem grants have been admitted.
  elif backend notin ["temporary","direct"]:reject()

proc supervisorPacket(app,mode,backend,policyRevision,chdir:string; fields:Table[string,string];
                      payload:seq[string]):seq[string] =
  if fields.len>1024 or not validPolicyRevision(policyRevision):
    reject("invalid supervisor packet metadata")
  var names:seq[string]
  for name in fields.keys:
    if name.startsWith("DBUS_") or inheritedNetworkProxy(name):
      continue
    names.add(name)
  names.sort()
  result = @["named-supervisor-v7",app,mode,backend,policyRevision,chdir,$names.len]
  for name in names:
    if not validEnvironmentName(name) or '\0' in fields[name]:
      reject("invalid environment field in supervisor packet: " & name)
    result.add([name,fields[name]])
  result.add(payload)

proc runNamedSupervisor(account:DesktopAccount; profile:AppProfile; mode,backend,policyRevision:string;
                        fields:Table[string,string]; payload:seq[string]; cancel:cint;
                        localOffline = false) {.noreturn.} =
  if not trustedExecutable(supervisor,0):reject("untrusted sandbox supervisor binary")
  # The resource owner selects the actual persistent working directory.
  # Carry a cwd hint only. The supervisor selects an admitted directory.
  var working=account.home
  if backend in ["ram","privacy"]:working=privateHome
  elif backend=="persistent" and profile.id in ["code","chatgpt"]:
    try:working=getCurrentDir()
    except OSError:working=account.home
    var usable=working.len>0 and working.len<=4096 and working[0]=='/'
    for ch in working:
      if ord(ch)<32 or ord(ch)==127:usable=false
    if not usable:working=account.home
  var fd=createSealedArguments(supervisorPacket(profile.id,mode,backend,policyRevision,working,fields,payload))
  defer:closeOwned(fd)
  assertSessionOpen(account)
  disarmDispatch()
  if pollUntil([cancel],0)!=0:reject("named launch cancelled")
  unblockShutdown()
  let supervisorMode = if localOffline: "--local-offline" else: "--broker-launch"
  execExplicit(@[supervisor, supervisorMode, $fd], @managedEnvironment)

proc runNamedPreparation*(args:seq[string]) {.noreturn.} =
  if not nativeNamedRequest(args):reject("not a valid named preparation request")
  let request=parseRequest(args)
  requireNamedDispatchConfinement(request.app)
  if request.app=="chatgpt":
    let lbl = launcherConfinementLabel()
    if not matchesConfinementBase(lbl, "labwc-chatgpt") and not isUnconfinedOrAbsent(lbl):
      reject("chatgpt preparation requires labwc-chatgpt confinement")
  let marker=if request.app=="bitwarden":bitwardenMarker else:nativeMarker
  let other=if request.app=="bitwarden":nativeMarker else:bitwardenMarker
  if getEnv(marker)!="1" or getEnv(other).len!=0 or getEnv(compatibilityMarker).len!=0:reject()
  delEnv(marker)
  if systemOwnerUid(anchor)!=0 or armDispatch()!=0:reject()
  let account=discoverDesktopAccount()
  requireManagedSession(request.app)
  assertSessionOpen(account)
  let profile=profileFor(scopeManaged,request.app)
  disarmDispatch()
  let cancel=cancellationFd()
  if cancel<3:reject()
  defer:closeChildFd(cancel)
  var input = @["PATH=" & applicationPath]
  for name,value in envPairs():
    if applicationEnvironmentInput(name):input.add(name & "=" & value)
  var admitted=decodePacket(readPreparationPacket(@[discovery,"--prepare-reentry",request.app,request.requested],input,cancel,7000),profile,request.requested)
  if admitted.fields["HOME"]!=account.home or admitted.fields["USER"]!=account.name or
      admitted.fields["XDG_RUNTIME_DIR"]!=account.runtime:reject()
  let backend=namedBackend(profile,admitted.mode)
  if backend=="torrent":
    # The dedicated torrent owner independently admits GPG, session policy,
    # storage and the lease. Do not start a duplicate credential transaction.
    let executable=admittedExecutable(profile,admitted.mode)
    assertSessionOpen(account)
    if pollUntil([cancel],0)!=0:reject()
    unblockShutdown()
    execInherited(@[executable,"--managed-session","--requested-mode=" & request.requested,
      "--selected-mode=" & admitted.mode,"--"] & request.payload)
  if needPrimaryGpg in profile.needs and
      credentialTransaction(credentialPaths,account.uid,cancel)!=0:reject()
  if armDispatch()!=0:reject()
  assertSessionOpen(account)
  let preferences=applicationPreferences(anchor,policyRoot,request.app)
  if preferences.policyRevision!=admitted.policyRevision or
      (request.policyRevision.len>0 and request.policyRevision!=preferences.policyRevision):
    stderr.writeLine("labwc-app: warning: policy revision changed during preparation; using fresh root-owned policy")
  let localOffline = preferences.network.enabled == gateFalse
  let temporary=backend=="temporary"
  let effective=if temporary:
    (if preferences.accelerationAllowed(): "intel" else: "launch")
  else: admitted.mode
  let executable=admittedExecutable(profile,effective)
  let payload = @[executable,"--"] & request.payload
  var fields=admitted.fields
  if backend in ["persistent","ram","privacy","temporary"] or
      (backend=="direct" and request.app in ["agenda","calix"]):
    if request.app=="agenda" and agendaStateRaw(account.home.cstring,cuint(account.uid))!=0:
      reject("cannot prepare agenda state directory")
    applyDiagnostics(fields,preferences)
    projectSandboxEnvironment(profile,account,backend,fields)
    runNamedSupervisor(account,profile,effective,backend,preferences.policyRevision,fields,payload,cancel,localOffline)
  if backend!="direct" or not trustedExecutable(gate,0):reject()
  let modeVal = case effective
    of "intel": modeIntel
    of "nvidia": modeNvidia
    else: modeLaunch
  var gfx = preferences.effectiveGraphics(profile.defaultRenderer, modeVal)
  var selection = GpuSelection()
  if gfx.acceleration and (effective in ["intel","nvidia"] or gfx.vulkan):
    try:
      selection = discoverGpu(effective,gpuRoots,0)
    except ValueError:
      if not gfx.fallbackSoftware: raise
  if gfx.acceleration and (effective in ["intel","nvidia"] or gfx.vulkan) and not selection.available:
    if not gfx.fallbackSoftware: reject()
    gfx.acceleration = false
    gfx.opengl = false
    gfx.vulkan = false
    gfx.renderer = if profile.defaultRenderer == "cairo": "cairo" else: "software"
    gfx.videoDecode = false
    gfx.videoEncode = false
    gfx.webgpu = false
  var vulkanIcd = ""
  if selection.available and gfx.acceleration and gfx.vulkan:
    vulkanIcd = resolveVulkanIcd(gpuRoots, 0, selection.vendor)
    if vulkanIcd.len == 0:
      if not gfx.fallbackSoftware: reject()
      gfx.acceleration = false
      gfx.opengl = false
      gfx.vulkan = false
      gfx.renderer = "software"
      gfx.videoDecode = false
      gfx.videoEncode = false
      gfx.webgpu = false
  if selection.available and gfx.acceleration:
    for name in gpuSelectorNames:fields.del(name)
    for name,value in gpuEnvironment(selection,gpuRoots.dev,gpuRoots.egl,
        vulkan = gfx.vulkan, vulkanIcd = vulkanIcd):fields[name]=value.getStr()
    if not gfx.videoDecode:
      fields.del("LIBVA_DRIVER_NAME")
      fields.del("NVD_BACKEND")
    if gfx.vulkan:
      fields["GSK_RENDERER"]="vulkan"
      fields.del("GDK_DISABLE")
      fields["QSG_RHI_BACKEND"]="vulkan"
      fields["SDL_RENDER_DRIVER"]="vulkan"
    if fields.hasKey("QTWEBENGINE_CHROMIUM_FLAGS"):
      let node=gpuRoots.dev / selection.node
      let flags=fields["QTWEBENGINE_CHROMIUM_FLAGS"]
      if "--render-node-override" in flags or "--hardware-video-device-path" in flags:reject()
      fields["QTWEBENGINE_CHROMIUM_FLAGS"]="--render-node-override=" & node & " --hardware-video-device-path=" & node & " " & flags
  elif (not gfx.acceleration) or (gfx.renderer in ["software","cairo"]):
    for name in gpuSelectorNames:fields.del(name)
    fields["LIBGL_ALWAYS_SOFTWARE"]="1"
    if gfx.renderer=="cairo":
      fields["GSK_RENDERER"]="cairo"
      fields["GDK_DISABLE"]="vulkan,gl,egl"
  applyDiagnostics(fields,preferences)
  let diagPolicy = diagnosticPolicyFor(preferences, request.app)
  recordGpuSelection(account.runtime,fields,selection,gpuRoots.dev,diagPolicy)
  recordFinalEnvironment(account.runtime,fields,diagPolicy)
  if admitted.mode notin ordinary:reject()
  assertSessionOpen(account)
  disarmDispatch()
  if pollUntil([cancel],0)!=0:reject()
  unblockShutdown()
  execExplicit(@[gate,"--direct",request.app,effective,preferences.policyRevision] & payload,
    environmentVector(fields,true))

proc namedPreparationSelfTest*():bool =
  let request=parseRequest(@["--session-reentry","--application=calix","--mode=auto","--","literal",""])
  if request.app!="calix" or request.requested!="auto" or request.payload != @["literal",""]:return false
  if not nativeNamedRequest(@["--session-reentry","--application=agenda","--mode=intel","--"]):return false
  for profileId in ["chromium","code","bitwarden","tutanota","tor-browser","qbittorrent"]:
    if not nativeNamedRequest(@["--session-reentry","--application=" & profileId,"--mode=auto","--"]):return false
  if namedBackend(profileFor(scopeManaged,"chromium"),"launch")!="persistent" or
      namedBackend(profileFor(scopeManaged,"tor-browser"),"intel")!="ram" or
      namedBackend(profileFor(scopeManaged,"tor-browser"),"pure-privacy")!="ram" or
      namedBackend(profileFor(scopeManaged,"qbittorrent"),"launch")!="torrent" or
      namedBackend(profileFor(scopeManaged,"chromium"),"pure-privacy")!="privacy":return false
  if not nativeNamedRequest(@["--session-reentry","--application=chatgpt","--mode=auto","--"]):return false
  if environmentVector({"LD_PRELOAD":"/fixture/lib.so","HOME":"/home/fixture"}.toTable,true)!=
      @["HOME=/home/fixture","LABWC_PAYLOAD_LD_PRELOAD=/fixture/lib.so"]:return false
  # Exercise the actual V4 producer/consumer without accessing host state.
  let fixtureRev=repeat('c',64)
  let profile=profileFor(scopeManaged,"calix")
  let fixture=DesktopAccount(uid:1000,gid:1000,name:"fixture",home:"/home/fixture",runtime:"/run/user/1000")
  let packet=namedEnvironment(fixture,initTable[string,string](),profile,"intel",fixtureRev)
  let decoded=decodePacket(packet,profile,"auto")
  if decoded.mode!="intel" or decoded.policyRevision!=fixtureRev:return false
  let browser=profileFor(scopeManaged,"chromium")
  var privacy=decodePacket(namedEnvironment(fixture,initTable[string,string](),browser,"pure-privacy",fixtureRev),browser,"auto")
  privacy.fields["HTTPS_PROXY"]="http://127.0.0.1:8080"
  privacy.fields["proxy_password"]="fixture"
  projectSandboxEnvironment(browser,fixture,"privacy",privacy.fields)
  if privacy.fields.hasKey("HTTPS_PROXY") or privacy.fields.hasKey("proxy_password"):return false
  if privacy.fields["HOME"]!=privateHome or privacy.fields["USER"]!="user" or
      privacy.fields["LANG"]!="C.UTF-8" or privacy.fields.hasKey("DBUS_SESSION_BUS_ADDRESS"):return false
  let handoff=supervisorPacket(browser.id,privacy.mode,"privacy",fixtureRev,privateHome,privacy.fields,@[browser.privacyExecutable,"--","literal",""])
  if handoff[0..5] != @["named-supervisor-v7","chromium","pure-privacy","privacy",fixtureRev,privateHome] or
      handoff[^4..^1] != @[browser.privacyExecutable,"--","literal",""]:return false
  for invalid in [packet[0..^2], packet & "LABWC_NATIVE_FINAL_ENVIRONMENT_V4\0",
      packet & "PATH=/bad\0", packet.replace("V4=calix:","V4=other:")]:
    try:
      discard decodePacket(invalid,profile,"auto")
      return false
    except ValueError:discard
  try:
    discard decodePacket(packet,profile,"nvidia")
    return false
  except ValueError:discard
  for args in [@["--session-reentry","--application=../calix","--mode=auto","--"],
      @["--session-reentry","--application=calix","--mode=bad","--"]]:
    try:
      discard parseRequest(args)
      return false
    except ValueError:discard
  true
