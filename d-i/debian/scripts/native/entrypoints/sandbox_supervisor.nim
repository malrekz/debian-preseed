## Scoped parent entrypoint. No arbitrary command or host path override.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native sandbox supervisor target".}
import std/[os,posix]
import native_descriptors, native_sandbox_command, native_supervisor, native_session_account
import managed_network_workload_ipc

try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]: quit(if supervisorSelfTest():0 else:1)
  if getuid()==0 or getuid()!=geteuid():quit(1)
  let brokerOwned=args.len==4 and args[0]=="--broker-session"
  let brokerLaunch=args.len==2 and args[0]=="--broker-launch"
  if not brokerOwned and not brokerLaunch:quit(1)
  if brokerOwned and (args[1]!="3" or args[2]!="4" or not verifiedWorkloadChannel(4)):quit(1)
  let fd=parseDescriptor(args[1])
  # Keep the exact immutable input FD until the outer broker request
  # has transferred it; the private child consumes it once.
  let packet=parseArgumentBlock(readSealedArguments(fd))
  let plan=parseSupervisorPlan(packet)
  when defined(webappEnabled):
    if plan.isWebApp:
      requireWebAppSupervisorConfinement()
      if not brokerOwned:
        requireWebAppSession(plan.webapp.appId, plan.webapp.instance)
        quit(superviseWebAppClient(plan.webapp, fd))
      discard posix.close(fd)
      quit(superviseBrokerWebApp(plan.webapp, 4, args[3]))
  requireNamedDispatchConfinement(plan.app)
  if not brokerOwned:requireManagedSession(plan.app)
  if plan.app=="chatgpt" and launcherConfinementLabel()!="labwc-chatgpt (enforce)\n":quit(1)
  if brokerLaunch:quit(superviseNativeClient(plan.app,fd))
  discard posix.close(fd)
  # A local named supervisor is no longer an entrypoint. Only a
  # verified broker channel may prepare or release this sandbox.
  quit(superviseBrokerNamed(plan,4,args[3]))
except CatchableError:
  stderr.writeLine("managed sandbox native supervisor admission failed")
  quit(1)
