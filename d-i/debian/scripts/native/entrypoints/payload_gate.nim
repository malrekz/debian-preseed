## Fixed payload executor; leased scopes require parent authorization.
import std/[os, posix, strutils]
import native_sandbox_command, native_descriptors, native_process, native_sandbox_admission, native_app_capabilities, native_app_plan, native_chromium_adapter
import native_session_account, native_dbus_lifecycle, native_app_preferences
import native_private_display, native_trusted_paths
import native_sandbox_process, native_child_process, native_family_arguments
import managed_network_workload_ipc

const
  loaderPrefix = "LABWC_PAYLOAD_"
  proxySession = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-proxy-session"

# Admit only ordinary account-owned data roots, not symlinks or arbitrary
# qBittorrent still submits its own dedicated sandbox recipe. The gate
# derives these two optional appearance mounts from the actual desktop account.
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <linux/close_range.h>
#include <sys/socket.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int labwc_webapp_handoff_fds(int plan_fd, int ctrl_fd) {
    int seals = fcntl(plan_fd, F_GET_SEALS);
    const int need = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (seals < 0 || (seals & need) != need) return -1;
    int stype = 0;
    socklen_t slen = sizeof stype;
    if (getsockopt(ctrl_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_SEQPACKET)
        return -1;
    int tp = fcntl(plan_fd, F_DUPFD_CLOEXEC, 8);
    int tc = fcntl(ctrl_fd, F_DUPFD_CLOEXEC, 8);
    if (tp < 8 || tc < 8) {
        if (tp >= 0) close(tp);
        if (tc >= 0) close(tc);
        return -1;
    }
    if (dup2(tp, 3) != 3 || dup2(tc, 4) != 4 ||
        fcntl(3, F_SETFD, 0) != 0 || fcntl(4, F_SETFD, 0) != 0 ||
        syscall(SYS_close_range, 5U, ~0U, 0U) != 0) {
        return -1;
    }
    return 0;
}
static int labwc_torrent_theme(const char *home, const char *relative, unsigned uid) {
    struct open_how root_how = {
        .flags = O_PATH | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
    };
    int root = syscall(SYS_openat2, AT_FDCWD, home, &root_how, sizeof root_how);
    if (root < 0) return -1;
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS
    };
    int fd = syscall(SYS_openat2, root, relative, &how, sizeof how);
    int saved = errno;
    close(root);
    if (fd < 0) return saved == ENOENT ? 0 : -1;
    struct stat st;
    int valid = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
        st.st_uid == uid && !(st.st_mode & 0002) &&
        faccessat(fd, ".", R_OK | X_OK, AT_EACCESS) == 0;
    close(fd);
    return valid ? 1 : -1;
}
""".}
proc torrentThemeRaw(home, relative: cstring; uid: cuint): cint
    {.importc: "labwc_torrent_theme", nodecl.}
proc webappHandoffFdsRaw(planFd, ctrlFd: cint): cint
    {.importc: "labwc_webapp_handoff_fds", nodecl.}

proc torrentThemeMounts(account: DesktopAccount): seq[string] =
  const sandboxHome = "__INSTALLER_PATH_DIR_HOME__/user"
  for relative in [".config/qt6ct", ".config/Kvantum"]:
    let admitted = torrentThemeRaw(account.home.cstring, relative.cstring, cuint(account.uid))
    if admitted < 0:
      raise newException(ValueError, "unsafe qBittorrent appearance directory")
    if admitted == 0: continue
    let source = account.home & "/" & relative
    var destinations = @[sandboxHome & "/" & relative]
    if relative == ".config/qt6ct" and account.home != sandboxHome:
      destinations.add(source)
    for destination in destinations:
      var current = ""
      for component in parentDir(destination).split('/'):
        if component.len == 0: continue
        current.add("/" & component)
        result.add(["--dir", current])
      result.add(["--ro-bind", source, destination])

proc payloadEnvironmentName(name: string): string =
  if name == loaderPrefix & "LD_PRELOAD": return "LD_PRELOAD"
  if name == loaderPrefix & "LD_LIBRARY_PATH": return "LD_LIBRARY_PATH"
  if name.startsWith(loaderPrefix) or name.startsWith("LD_"):
    raise newException(ValueError, "invalid managed payload loader field")
  name

proc execEnvironmentName(name: string; deferLoader: bool): string =
  let admitted = payloadEnvironmentName(name)
  # The CONNECT owner is another trusted native helper, not the vendor
  # executable. Leave its loader inputs inert until it spawns that payload.
  if deferLoader: name else: admitted

proc readPayloadGraphics(): tuple[present: bool, policy: EffectiveGraphics] =
  let raw = getEnv(loaderPrefix & "GRAPHICS")
  if raw.len > 0:
    result.policy = decodeGraphicsPolicy(raw)
    result.present = true

proc execManaged(payload: seq[string]) {.noreturn.} =
  validateExecArguments(payload)
  var environment: seq[string]
  for name, value in envPairs():
    if name == loaderPrefix & "GRAPHICS": continue
    environment.add(payloadEnvironmentName(name) & "=" & value)
  execExplicit(payload, environment)

proc selfTest(): int =
  if not privateDisplaySelfTest() or not torArgumentSelfTest() or not dbusPermissionSelfTest(): return 1
  if payloadEnvironmentName("HOME") != "HOME" or
      payloadEnvironmentName(loaderPrefix & "LD_PRELOAD") != "LD_PRELOAD" or
      payloadEnvironmentName(loaderPrefix & "LD_LIBRARY_PATH") != "LD_LIBRARY_PATH": return 1
  for name in ["HOME",loaderPrefix & "LD_PRELOAD",loaderPrefix & "LD_LIBRARY_PATH"]:
    if execEnvironmentName(name,true)!=name or
        execEnvironmentName(name,false)!=payloadEnvironmentName(name):return 1
  for invalid in ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
                  loaderPrefix & "LD_AUDIT", loaderPrefix & "HOME"]:
    var rejected = false
    for deferLoader in [false,true]:
      rejected = false
      try: discard execEnvironmentName(invalid,deferLoader)
      except ValueError: rejected = true
      if not rejected: return 1
  if parseDescriptor("3") != 3 or parseDescriptor("4096") != 4096: return 1
  for invalid in ["", "0", "2", "03", "-1", "+3", "2147483648", "3x"]:
    var rejected = false
    try: discard parseDescriptor(invalid)
    except ValueError: rejected = true
    if not rejected: return 1
  let fixedGate = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  let options = @["--clearenv", "--setenv", "LITERAL", "--", "--unshare-all"]
  let arguments = @["--named-graceful", "100", "chromium", "launch", "persistent",
                    "chromium", "broker-private", "/usr/bin/fixture", "--", "", "--help"]
  let parts = splitBubblewrapCommand(options & @["--", fixedGate] & arguments)
  if parts.options != options or parts.payload != arguments: return 1
  for invalid in [options, options & @["--", "/usr/bin/fixture", "--temporary"],
                  options & @["--", fixedGate, "--prepare-sandbox", "3"],
                  @["--setenv", "X", "--"]]:
    var rejected = false
    try: discard splitBubblewrapCommand(invalid)
    except ValueError: rejected = true
    if not rejected: return 1
  let profile = profileFor(scopeManaged, "chromium")
  let payload = @[profile.executable, "--", "--", "literal; $HOME", ""]
  let expected = @[profile.executable] &
    chromiumArguments("chromium", modeLaunch) & @["--", "literal; $HOME", ""]
  if materializeNamedSandbox("chromium", "launch", "persistent", "chromium", "broker-private", payload) != expected:
    return 1
  if materializeNamedSandbox("chromium", "launch", "persistent", "chromium", "local-isolated", payload) != expected:
    return 1
  let torrent = profileFor(scopeManaged, "qbittorrent")
  for modeFlag in ["broker-isolated", "broker-private", "broker-host"]:
    if materializeNamedSandbox("qbittorrent", "launch", "dedicated-torrent", "qbittorrent", modeFlag,
        @[torrent.privacyExecutable]) != @[torrent.privacyExecutable]:
      return 1
  for badTorrentFlag in ["local-isolated", "offline", "online"]:
    var rejected = false
    try:
      discard materializeNamedSandbox("qbittorrent", "launch", "dedicated-torrent", "qbittorrent",
        badTorrentFlag, @[torrent.privacyExecutable])
    except ValueError: rejected = true
    if not rejected: return 1
  for bad in ["retired-app-a", "unknown", "tor-browser"]:
    var rejected = false
    try: discard materializeNamedSandbox(bad, "launch", "persistent", bad, "broker-private", payload)
    except ValueError: rejected = true
    if not rejected: return 1
  for retiredMode in ["online","offline","transparent"]:
    var rejected=false
    try:discard materializeNamedSandbox("chromium","launch","persistent","chromium",retiredMode,payload)
    except ValueError:rejected=true
    if not rejected:return 1
  var prefixRejected=false
  try:discard materializeNamedSandbox("chromium","launch","persistent","chromium","broker-private",
      @[proxySession,"chromium"] & payload)
  except ValueError:prefixRejected=true
  if not prefixRejected:return 1
  let help = profileFor(scopeManaged, "help")
  let direct = @[help.executable, "--", "--topic", "start.help"]
  for mode in ["launch", "intel", "nvidia"]:
    if materializeUnleased("help", mode, "direct", direct) !=
        @[help.executable, "--topic", "start.help"]: return 1
    if materializeUnleased("help", mode, "direct", @[help.executable, "--"]) !=
        @[help.executable]: return 1
  for invalid in [@[help.executable, "--", "--verify-installed-library"],
                  @[help.executable, "--", "--help"],
                  @[help.executable, "--", "--topic", "a..b"],
                  @[help.executable, "--", "--topic", "start.help", "extra"],
                  @[help.executable, "--render-node-override=/dev/dri/renderD128",
                    "--hardware-video-device-path=/dev/dri/renderD128", "--"]]:
    var rejected = false
    try: discard materializeUnleased("help", "launch", "direct", invalid)
    except ValueError: rejected = true
    if not rejected: return 1
  var temporaryRejected = false
  try: discard materializeUnleased("help", "intel", "temporary", direct)
  except ValueError: temporaryRejected = true
  if not temporaryRejected: return 1
  if materializeUnleased("qbittorrent", "launch", "direct", @[torrent.executable, "--"]) !=
      @[torrent.executable]: return 1
  if materializeUnleased("chromium", "nvidia", "temporary", @[profile.executable, "--"]) !=
      @[profile.executable] & chromiumArguments("chromium", modeNvidia): return 1
  block:
    var directPersistentRejected = false
    try: discard materializeUnleased("chromium", "launch", "direct", @[profile.executable, "--"])
    except ValueError: directPersistentRejected = true
    if not directPersistentRejected: return 1
  for bad in ["chromium", "retired-app-a", "unknown", "tor-browser"]:
    var rejected = false
    try: discard materializeUnleased(bad, "launch", "direct", direct)
    except ValueError: rejected = true
    if not rejected: return 1
  0

try:
  var args = commandLineParams()
  if args == @["--installer-self-test"]: quit(selfTest())
  var privatePacket = false
  var sealedNamed = false
  var sealedNormal = false
  if args.len > 0 and args[0] == "--sealed-payload":
    if args.len != 2 or getuid() == 0 or geteuid() == 0: quit(1)
    let fd = parseDescriptor(args[1])
    try:
      args = parseArgumentBlock(readSealedArguments(fd))
    finally:
      discard posix.close(fd)
    if args.len == 0 or args[0] notin ["--named-normal", "--named-graceful", "--named-private-display", "--normal", "--webapp-graceful"]:
      quit(1)
    sealedNamed = args[0] in ["--named-normal","--named-graceful"]
    sealedNormal = args[0] == "--normal"
    when defined(webappEnabled):
      if args[0] == "--webapp-graceful":
        if args.len != 7 or args[5] != "--" or
            args[6] != "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime":
          quit(1)
        let wlbl = launcherConfinementLabel()
        if not matchesConfinementBase(wlbl, "labwc-webapp-bwrap") and not isUnconfinedOrAbsent(wlbl):
          raise newException(ValueError, "webapp payload gate requires labwc-webapp-bwrap confinement")
        let authFd = parseDescriptor(args[1])
        let planFd = parseDescriptor(args[2])
        let ctrlFd = parseDescriptor(args[3])
        let maintOp = args[4]
        if authFd in [fd, planFd, ctrlFd] or planFd in [fd, ctrlFd] or ctrlFd == fd:
          quit(1)
        if maintOp notin ["-", "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions"]:
          quit(1)
        let sysUid = systemOwnerUid("__INSTALLER_PATH_DIR_USR__")
        if not trustedExecutable(args[6], sysUid):
          quit(1)
        if not consumeAuthorization(authFd): quit(1)
        if webappHandoffFdsRaw(planFd, ctrlFd) != 0: quit(1)
        var cleanEnv: seq[string]
        for k, v in envPairs():
          if k.startsWith("WEBKIT_") or k.startsWith("WPE_") or k.startsWith("LD_") or
              k.startsWith(loaderPrefix) or k in ["DBUS_SYSTEM_BUS_ADDRESS", "DISPLAY",
              "XAUTHORITY", "WAYLAND_SOCKET", "GLIBC_TUNABLES", "GCONV_PATH"]:
            continue
          cleanEnv.add(k & "=" & v)
        # Bubblewrap has set no_new_privs; exec runtime directly so AppArmor stacks
        # labwc-webapp-bwrap//&labwc-webapp-runtime (strictly narrower subset).
        var targetArgv = @[args[6]]
        if maintOp == "-": targetArgv.add("--supervised")
        else: targetArgv.add(["--maintenance", maintOp])
        unblockShutdown()
        execExplicit(targetArgv, cleanEnv)
    if args[0] == "--named-private-display":
      if args.len < 10: quit(1)
      let authorization = parseDescriptor(args[1])
      let outer = parseDescriptor(args[2])
      if authorization in [fd,outer] or outer==fd: quit(1)
      privatePacket = true
    if args.len < 2 or parseDescriptor(args[1]) == fd:
      quit(1)
  if args.len > 0 and args[0] == "--prepare-torrent-sandbox":
    let expectedParent = getppid()
    if args.len!=4 or getuid()==0 or geteuid()==0:quit(1)
    let fd=parseDescriptor(args[1])
    let brokerChannel=parseDescriptor(args[3])
    requireBrokerTorrentSession()
    if brokerChannel==fd or not verifiedWorkloadChannel(brokerChannel):quit(1)
    let prefix= @[args[2]]
    var command: seq[string]
    try:
      command = parseArgumentBlock(readSealedArguments(fd))
      validateNamedCommand(command, prefix, $getuid(), $getgid(), fd,true,true)
    finally:
      discard posix.close(fd)
    let parts = splitBubblewrapCommand(command)
    let payload = parts.payload
    # Only the broker-spawned dedicated owner may submit this recipe.
    # Other application launchers use the native named supervisor.
    if payload[4] != "dedicated-torrent": quit(1)
    requireBrokerTorrentSession()
    let account = discoverDesktopAccount()
    assertSessionOpen(account)
    let passed = torrentRecipeDescriptors(parts.options, payload, account.runtime, account.name)
    if brokerChannel in passed:quit(1)
    discard posix.close(brokerChannel) # Never delegate the broker channel to bwrap or payload.
    var cancel = cancellationFd()
    var buses: TemporaryBuses
    var child = emptyChild()
    var invocation = BubblewrapInvocation(optionsFd: -1, payloadFd: -1)
    var status = 1
    try:
      if cancel < 3 or not armOwnerDeath(expectedParent):
        raise newException(IOError, "torrent parent lifecycle unavailable")
      let preferences=applicationPreferences("__INSTALLER_PATH_DIR_USR__",
        "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps","qbittorrent")
      buses = startTemporaryBuses(account.uid, cancel, preferences, "qbittorrent")
      let themeMounts = if preferences.storage.integration.theme != gateFalse:
        torrentThemeMounts(account)
      else: newSeq[string]()
      command = parts.options & themeMounts &
        filteredBusBindings(account.runtime, buses.sessionEndpoint, buses.systemEndpoint) &
        @["--setenv", "DBUS_SESSION_BUS_ADDRESS", "unix:path=" & account.runtime & "/bus",
          "--setenv", "DBUS_SYSTEM_BUS_ADDRESS", temporarySystemAddress(account.runtime, buses.systemEndpoint),
          "--", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"] & payload
      # Native-added bind operands and caller descriptors are disjoint.
      # The original recipe was already checked against the sealed packet FD.
      invocation = sealBubblewrapInvocation(prefix, command)
      if pollUntil([cancel], 0) != 0: raise newException(IOError, "torrent startup cancelled")
      child = spawnOwned(invocation.argv,
        @["PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin", "LANG=C.UTF-8"],
        @[invocation.optionsFd, invocation.payloadFd] & passed, true)
      closeBubblewrapInvocation(invocation)
      # Bubblewrap, never this supervisor, owns the readiness, blocking,
      # authorization descriptors after the handoff.
      for descriptor in passed: discard posix.close(descriptor)
      status = superviseTemporaryPayload(buses, child, cancel, 6000)
    finally:
      closeBubblewrapInvocation(invocation)
      let childClean = retireChild(child)
      let busClean = stopTemporaryBuses(buses)
      closeOwned(cancel)
      if not childClean or not busClean:
        raise newException(CleanupError, "torrent filtered bus retirement uncertain")
    quit(status)
  if args.len > 0 and args[0]=="--direct":
    if args.len < 6 or getuid() == 0 or geteuid() == 0: quit(1)
    let profile = profileFor(scopeManaged, args[1])
    let preferences = applicationPreferences("__INSTALLER_PATH_DIR_USR__",
      "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps", args[1])
    if not validPolicyRevision(args[3]): quit(1)
    if args[3] != preferences.policyRevision:
      stderr.writeLine("labwc-payload-gate: warning: direct policy revision changed; using fresh root-owned policy")
    if preferences.dbusExplicitInOverlay: quit(1)
    let modeVal = case args[2]
      of "launch": modeLaunch
      of "intel": modeIntel
      of "nvidia": modeNvidia
      else: raise newException(ValueError, "invalid direct mode")
    let gfx = preferences.effectiveGraphics(profile.defaultRenderer, modeVal)
    let payload = materializeUnleased(args[1], args[2], "direct", args[4..^1], true, gfx)
    execManaged(payload)
  if privatePacket:
    # Not a public argv route. Require the exact enforced child label,
    # namespace PID and NNP before accepting either descriptor.
    let profile = profileFor(scopeManaged,args[4])
    requirePrivateDisplayDomain(true,privateDisplayRoute(profile))
    if not privateDisplayEligible(profile,args[5]) or args[6]!="persistent" or
        args[7]!=args[4] or args[8] notin ["broker-private","broker-isolated","local-isolated"]: quit(1)
    let gfx = readPayloadGraphics()
    let payload = materializeNamedSandbox(args[4],args[5],args[6],args[7],args[8],args[9..^1],
      gfx.present, gfx.policy)
    validateExecArguments(payload)
    var environment:seq[string]
    for name,value in envPairs():
      if name == loaderPrefix & "GRAPHICS": continue
      environment.add(payloadEnvironmentName(name) & "=" & value)
    let fd = parseDescriptor(args[1])
    var outer = parseDescriptor(args[2])
    if not consumeAuthorization(fd): quit(1)
    quit(supervisePrivateDisplay(payload,environment,args[3],outer,uint32(getuid()),
      systemOwnerUid("__INSTALLER_PATH_DIR_USR__"),false))
  if sealedNormal and args.len >= 5:
    # Sealed configured-client boundary: only the fixed configured-payload
    # executor may run after consuming the broker-released authorization byte.
    const configuredExecutor = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-payload"
    let authFd = parseDescriptor(args[1])
    let envFd = parseDescriptor(args[3])
    if authFd == envFd or args[2] != configuredExecutor or
        not trustedExecutable(configuredExecutor, systemOwnerUid("__INSTALLER_PATH_DIR_USR__")):
      quit(1)
    validateExecArguments(args[4..^1])
    if not consumeAuthorization(authFd): quit(1)
    unblockShutdown()
    execExplicit(args[2..^1], @["PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin", "LANG=C.UTF-8"])
  if args.len<8 or not sealedNamed or args[6] notin ["broker-host","broker-private","broker-isolated","local-isolated"]:
    raise newException(ValueError, "invalid sealed named payload network mode")
  let fd = parseDescriptor(args[1])
  let payload = args[7..^1]
  if args[4]=="dedicated-torrent":
    let tlbl = launcherConfinementLabel()
    if args[0]!="--named-graceful" or
        (not matchesConfinementBase(tlbl, "labwc-qbittorrent//qbittorrent-bwrap") and not isUnconfinedOrAbsent(tlbl)):
      raise newException(ValueError, "dedicated torrent payload confinement mismatch")
  let gfx = readPayloadGraphics()
  var admitted:seq[string]
  if args[4]=="temporary":
    let base=if args[2]=="chatgpt":"labwc-chatgpt//chatgpt-bwrap"
      else:"labwc-app//temporary-bwrap"
    let tlbl = launcherConfinementLabel()
    if args[0]!="--named-graceful" or args[2]!=args[5] or args[3] notin ["launch","intel"] or
        (not matchesConfinementBase(tlbl, base) and not isUnconfinedOrAbsent(tlbl)):
      raise newException(ValueError, "temporary payload confinement mismatch")
    admitted=materializeUnleased(args[2],args[3],"temporary",payload,gfx.present,gfx.policy)
  else:
    admitted=materializeNamedSandbox(args[2],args[3],args[4],args[5],args[6],payload,gfx.present,gfx.policy)
  validateExecArguments(admitted)
  if not consumeAuthorization(fd): raise newException(ValueError, "authorization consumption failed")
  if args[0]=="--named-graceful":unblockShutdown()
  execManaged(admitted)
except CatchableError as exc:
  stderr.writeLine("labwc-payload-gate: " & exc.msg)
  quit(1)
