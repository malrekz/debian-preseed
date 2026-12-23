## Root native entrypoints compiled separately; each variant has only its
## fixed operation surface. The installer builds the corresponding broker,
## policy and vendor gates before enabling any native unit.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported hardware tuning target".}
import std/[json,os,posix]
import root_guard, state_store, transaction
when defined(hardwareNvidiaBootstrap):
  import std/strutils
else:
  import selection

const
  stateRoot="__INSTALLER_PATH_DIR_RUN__/hardware-tuning"
  procRoot="__INSTALLER_PATH_DIR_PROC__"
when not defined(hardwareNvidiaBootstrap):
  const configRoot="__INSTALLER_PATH_DIR_ETC__/hardware-tuning"
when defined(hardwareWorker) or defined(hardwareNvidiaBootstrap):
  const
    sysRoot="__INSTALLER_PATH_DIR_SYS__"
    devRoot="__INSTALLER_PATH_DIR_DEV__"
    policyRoot="__INSTALLER_PATH_DIR_RUN__/hardware-tuning-policy"

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc reply(payload:JsonNode; ok=true):int =
  let data= $(%*{"ok":ok,"result":payload}) & "\n"
  if data.len>maxBytes: fail("hardware worker reply exceeds limit")
  stdout.write(data)
  stdout.flushFile()
  if ok: 0 else: 1

when defined(hardwareWorker):
  import worker
  proc main():int =
    let args=commandLineParams()
    if args != @["recover-all"] and (args.len notin 2..3 or
        args[0] notin ["intel","nvidia"] or args[1] notin ["apply","reset","report","health"] or
        (args[1]=="apply")!=(args.len==3)): return 2
    if args.len==3: discard parseProfile(args[2])
    admitRoot(procRoot,"hardware-tuning-worker")
    let roots=WorkerRoots(sys:sysRoot,procfs:procRoot,dev:devRoot,policy:policyRoot)
    var state=openStateDir(stateRoot)
    defer: state.close()
    if args == @["recover-all"]:
      var results=newJObject()
      var ok=true
      for vendor in Vendor:
        let leaf = $vendor & ".json"
        # Absent vendors have no AppArmor grants; only probe a journal/config
        # that actually exists. A symlink is not treated as an absent file.
        if not (fileExists(stateRoot/leaf) or symlinkExists(stateRoot/leaf) or
            fileExists(configRoot/leaf) or symlinkExists(configRoot/leaf)): continue
        try: results[$vendor]=runWorker(StateDir(-1),state,roots,vendor,resetProfile)
        except UnknownMutation: raise
        except CatchableError as exc:
          ok=false
          results[$vendor]= %*{"error":exc.msg}
      return reply(results,ok)
    let vendor=parseVendor(args[0])
    let action=workerAction(args[1])
    let profile=if args.len==3: parseProfile(args[2]) else: noProfile
    var config=StateDir(-1)
    if action!=resetProfile: config=openStateDir(configRoot)
    defer: config.close()
    reply(runWorker(config,state,roots,vendor,action,profile,checkCancelled))
elif defined(hardwarePolicyOwner):
  import policy_owner, system_state
  proc main():int =
    let args=commandLineParams()
    if args.len!=1 or args[0] notin ["status","prepare-runtime","prepare-boot",
        "activate","stop","disable","recover"]: return 2
    admitRoot(procRoot,"hardware-tuning-policy")
    var config=openStateDir(configRoot)
    defer: config.close()
    let installed=brokerConfig(config.readState("broker.json",configuration=true))
    var state=openStateDir(stateRoot)
    defer: state.close()
    let lock=state.lockState("policy-owner.lock")
    defer: discard posix.close(lock)
    let manager=openManager()
    defer: manager.close()
    var owner=initOwner(manager,state,installed.selection.installed,installed.powerProfilesApi)
    checkCancelled()
    reply(owner.execute(args[0]))
elif defined(hardwareNvidiaBootstrap):
  import child_runner, nvidia_policy
  const environment= @["PATH=__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_USR_SBIN__","LC_ALL=C"]
  proc command(argv:seq[string]; milliseconds:int) =
    # A previous interruption does not veto the rollback/reload path. The
    # parent service owns the hard cgroup deadline.
    let response=runChild(argv,environment,milliseconds,maximum=65536)
    if response.outcome==childUnknown:
      raise newException(UnknownMutation,"NVIDIA preparation helper outcome unknown")
    if response.outcome!=childExited or response.status!=0:
      fail("NVIDIA preparation command did not complete successfully")
  proc prepareCapabilities() =
    var args= @["__INSTALLER_PATH_DIR_USR_BIN__/nvidia-modprobe"]
    for leaf in ["config","monitor"]:
      let path=procRoot/"driver/nvidia/capabilities/mig"/leaf
      let data=readFixed(path,16384,missing=true)
      if data.len>0: args.add(@["-f",path])
    if args.len>1: command(args,5000)
  proc reloadPolicy() =
    command(@["__INSTALLER_PATH_DIR_USR__/sbin/apparmor_parser",
      "--config-file=__INSTALLER_PATH_DIR_DEV__/null",
      "--policy-features=__INSTALLER_PATH_DIR_USR_SHARE__/apparmor-features/features",
      "-I","__INSTALLER_PATH_DIR_ETC__/apparmor.d",
      "-I","__INSTALLER_PATH_DIR_USR_SHARE__/apparmor",
      "--base","__INSTALLER_PATH_DIR_ETC__/apparmor.d",
      "-r","-K","-T","-j","1","__INSTALLER_PATH_DIR_ETC__/apparmor.d/hardware-tuning"],8000)
    if "hardware-tuning-worker (enforce)" notin
        readFixed(sysRoot/"kernel/security/apparmor/profiles",1048576,trusted=false).splitLines():
      fail("enforced worker policy not observed after reload")
  proc main():int =
    let args=commandLineParams()
    if args.len!=0 and args != @["--verify"]: return 2
    admitRoot(procRoot,"nvidia-tuning-policy")
    var state=openStateDir(stateRoot)
    defer: state.close()
    var policy=openStateDir(policyRoot)
    defer: policy.close()
    if args.len==1:
      let lock=state.lockState("nvidia.lock")
      defer: discard posix.close(lock)
      policy.verifyPrepared(devRoot)
    else:
      checkCancelled()
      preparePolicy(state,policy,devRoot,prepareCapabilities,reloadPolicy)
    reply(newJObject())
else:
  {.error: "select exactly one hardware root entrypoint variant".}

when isMainModule:
  try: quit(main())
  except StateBusy as exc:
    stdout.writeLine($(%*{"ok":false,"error":exc.msg}))
    when defined(hardwareNvidiaBootstrap): quit(75)
    else: quit(1)
  except UnknownMutation as exc:
    stdout.writeLine($(%*{"ok":false,"outcome_unknown":true,"error":exc.msg[0..<min(exc.msg.len,8192)]}))
    quit(1)
  except CatchableError as exc:
    stdout.writeLine($(%*{"ok":false,"error":exc.msg[0..<min(exc.msg.len,8192)]}))
    quit(1)
