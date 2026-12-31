## Scoped parent entrypoint. No arbitrary command or host path override.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native sandbox supervisor target".}
import std/[os,posix]
import native_descriptors, native_sandbox_command, native_supervisor, native_session_account
import native_app_preferences, managed_network_workload_ipc

const
  supervisorAnchor = "__INSTALLER_PATH_DIR_USR__"
  supervisorPolicyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"

try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]: quit(if supervisorSelfTest():0 else:1)
  if getuid()==0 or getuid()!=geteuid():
    raise newException(ValueError, "root execution forbidden")
  let brokerOwned=args.len==4 and args[0]=="--broker-session"
  let brokerLaunch=args.len==2 and args[0]=="--broker-launch"
  let localOffline=args.len==2 and args[0]=="--local-offline"
  if not brokerOwned and not brokerLaunch and not localOffline:
    raise newException(ValueError, "unsupported supervisor invocation mode")
  if brokerOwned and (args[1]!="3" or args[2]!="4" or not verifiedWorkloadChannel(4)):
    raise newException(ValueError, "invalid broker channel descriptors")
  let fd=parseDescriptor(args[1])
  # Keep the exact immutable input FD until the outer broker request
  # has transferred it; the private child consumes it once.
  let packet=parseArgumentBlock(readSealedArguments(fd))
  let plan=parseSupervisorPlan(packet)
  when defined(webappEnabled):
    if plan.isWebApp:
      requireWebAppSupervisorConfinement()
      if localOffline:
        if plan.webapp.online:
          raise newException(ValueError, "local offline webapp supervision requires online=false")
        requireWebAppSession(plan.webapp.appId, plan.webapp.instance)
        discard posix.close(fd)
        quit(superviseLocalOfflineWebApp(plan.webapp))
      if not brokerOwned:
        requireWebAppSession(plan.webapp.appId, plan.webapp.instance)
        try:
          quit(superviseWebAppClient(plan.webapp, fd))
        except BrokerUnavailableError:
          stderr.writeLine("managed sandbox native supervisor: broker unavailable; launching webapp " &
            plan.webapp.appId & " in isolated offline sandbox")
          var offlineWebApp = plan.webapp
          offlineWebApp.online = false
          quit(superviseLocalOfflineWebApp(offlineWebApp))
      discard posix.close(fd)
      quit(superviseBrokerWebApp(plan.webapp, 4, args[3]))
  requireNamedDispatchConfinement(plan.app)
  if not brokerOwned:requireManagedSession(plan.app)
  if plan.app=="chatgpt":
    let lbl = launcherConfinementLabel()
    if not matchesConfinementBase(lbl, "labwc-chatgpt") and not isUnconfinedOrAbsent(lbl):
      raise newException(ValueError, "chatgpt supervisor requires labwc-chatgpt confinement")
  if localOffline:
    let prefs = applicationPreferences(supervisorAnchor, supervisorPolicyRoot, plan.app)
    if prefs.network.enabled != gateFalse:
      raise newException(ValueError, "local offline supervision requires network.enabled = false")
    discard posix.close(fd)
    quit(superviseLocalOfflineNamed(plan))
  if brokerLaunch:
    try:
      quit(superviseNativeClient(plan.app, fd))
    except BrokerUnavailableError:
      stderr.writeLine("managed sandbox native supervisor: broker unavailable; launching " &
        plan.app & " in isolated offline sandbox")
      quit(superviseLocalOfflineNamed(plan))
  discard posix.close(fd)
  # Online or host-networked named apps require a verified broker channel.
  quit(superviseBrokerNamed(plan,4,args[3]))
except CatchableError as exc:
  stderr.writeLine("managed sandbox native supervisor admission failed: " & exc.msg)
  quit(1)
