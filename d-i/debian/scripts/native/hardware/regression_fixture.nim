## Isolated guest regression driver. Not an installable executable.
## All device trees and state directories are supplied by the test harness.
import std/[json,os,options,posix,strutils,tables]
import transaction,selection,capability,installer_policy,installer_plan,
  nvidia_smi,nvidia_policy,state_store,intel_backend,local_socket,client_menu

when defined(hardwareRegression):
  import std/[dynlib,sets]
  import system_state, policy_owner, nvidia_backend, child_runner

proc requireRejected(operation:proc() {.closure.}) =
  var rejected=false
  try: operation()
  except CatchableError: rejected=true
  doAssert rejected

proc environment():string =
  let env=parseEnvironment(stdin.readAll())
  var obj=newJObject()
  for key,value in env.pairs: obj[key] = %value
  $obj

proc plan(family,selected,templates:string):string =
  var vendors:set[Vendor]
  for name in selected.split(','):
    case name
    of "intel": vendors.incl(intel)
    of "nvidia": vendors.incl(nvidia)
    else: raise newException(ValueError,"invalid fixture vendor")
  let policy=compileInstallPolicy(parseEnvironment(stdin.readAll()),1000,family,vendors)
  let publication=makeInstallPlan(policy,1000,1000,
    proc(relative:string):string = readFile(templates / relative),
    "/var/lib/installer-state/primary-defaults/desktop",
    """{"custom/battery":{"tooltip":true}}""",
    """{"custom/battery":{"tooltip":false}}""")
  var assets=newJObject()
  for a in publication.assets:
    assets[a.destination] = %*{"mode":a.mode,"content":a.content}
  var links=newJArray()
  for link in publication.links: links.add(%*[link.directory,link.unit])
  $(%*{"assets":assets,"links":links})

proc devicePolicy(root:string):string =
  let dev=root/"dev"
  var state=openStateDir(root/"state")
  defer: state.close()
  var policy=openStateDir(root/"policy")
  defer: policy.close()
  let initial=snapshotNodes(dev)
  doAssert initial.len==4
  var reloads=0
  let prepare:OwnershipCheck=proc() = discard
  let reload:OwnershipCheck=proc() = inc reloads
  preparePolicy(state,policy,dev,prepare,reload)
  doAssert reloads==1 and policy.readPolicy(recoveryBundle).isNone
  verifyPrepared(policy,dev)
  let original=policy.readPolicy(rulesFile).get()
  let receipt=policy.readPolicy(receiptFile).get()
  doAssert original.contains("/char/237:1 w,")
  let lock=state.lockState("nvidia.lock")
  try:
    requireRejected(proc() = preparePolicy(state,policy,dev,prepare,reload))
    doAssert reloads==1
  finally: discard posix.close(lock)
  var failures=0
  let failOnce:OwnershipCheck=proc() =
    inc failures
    if failures==1: raise newException(TuningError,"injected parser refusal")
  requireRejected(proc() = preparePolicy(state,policy,dev,prepare,failOnce))
  doAssert failures==2
  doAssert policy.readPolicy(rulesFile).get()==original
  doAssert policy.readPolicy(receiptFile).get()==receipt
  doAssert policy.readPolicy(recoveryBundle).isNone
  let unknown:OwnershipCheck=proc() =
    raise newException(UnknownMutation,"injected indeterminate parser completion")
  requireRejected(proc() = preparePolicy(state,policy,dev,prepare,unknown))
  doAssert policy.readPolicy(recoveryBundle).isSome
  requireRejected(proc() = verifyPrepared(policy,dev))
  preparePolicy(state,policy,dev,prepare,reload)
  verifyPrepared(policy,dev)
  doAssert policy.readPolicy(recoveryBundle).isNone
  moveFile(dev/"nvidia0",dev/"original")
  createSymlink(dev/"original",dev/"nvidia0")
  requireRejected(proc() = discard snapshotNodes(dev))
  requireRejected(proc() = verifyPrepared(policy,dev))
  removeFile(dev/"nvidia0")
  moveFile(dev/"original",dev/"nvidia0")
  verifyPrepared(policy,dev)
  original

proc stateFixture(root:string) =
  var state=openStateDir(root/"state")
  defer: state.close()
  let value = %*{"schema":"native-hardware-transaction/1","profile": newJNull(),"entries":[]}
  state.writeState("intel.json",value)
  doAssert state.readState("intel.json")==value
  let lock=state.lockState("intel.lock")
  try: requireRejected(proc() = discard state.lockState("intel.lock"))
  finally: discard posix.close(lock)
  removeFile(root/"state/intel.json")
  createSymlink(root/"outside",root/"state/intel.json")
  requireRejected(proc() = discard state.readState("intel.json"))
  removeFile(root/"state/intel.json")
  createHardlink(root/"outside",root/"state/intel.json")
  requireRejected(proc() = discard state.readState("intel.json"))
  removeFile(root/"state/intel.json")
  requireRejected(proc() = discard openStateDir(root/"untrusted"))

proc intelFixture(root:string) =
  for code in [ENODATA,EOPNOTSUPP,ENOSYS]:doAssert optionalReadUnavailable(code)
  for code in [EACCES,EPERM,EIO,ENODEV,EINVAL,ENOENT]:doAssert not optionalReadUnavailable(code)
  let sys=root/"sys"
  let procRoot=root/"proc"
  let inventory=discoverIntel(sys,procRoot,Limits(),true)
  doAssert inventory.packageCount==1
  var found=0
  var governor:Control
  for id,control in inventory.controls.pairs:
    if control.setting=="CPU_GOVERNOR":
      governor=control
      inc found
      doAssert control.read() == %"powersave"
      doAssert inventory.governors[id] == @["powersave"]
  doAssert found==1
  doAssert cpuTemperature(sys,1) == %50.0
  let path=sys/"devices/system/cpu/cpufreq/policy0/scaling_governor"
  moveFile(path,path & ".original")
  writeFile(path,"performance\n")
  requireRejected(proc() = discard governor.read())
  requireRejected(proc() = governor.write(%"powersave"))
  doAssert readFile(path)=="performance\n"
  writeFile(procRoot/"cpuinfo","vendor_id : AuthenticAMD\n")
  requireRejected(proc() = discard discoverIntel(sys,procRoot,Limits()))

{.emit: """
#include <sys/socket.h>
static int ht_fixture_pair(int *fds) {
    return socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, fds);
}
""".}
proc socketPair(fds:ptr cint):cint {.importc:"ht_fixture_pair",nodecl.}
proc socketFixture() =
  var fds:array[2,cint]
  doAssert socketPair(addr fds[0])==0
  defer:
    for fd in fds: discard posix.close(fd)
  sendFrame(fds[0],"{\"ok\":true}\n",nowMillis()+500)
  doAssert strictJson(readFrame(fds[1],1024,nowMillis()+500))["ok"].getBool()
  sendFrame(fds[0],"{",nowMillis()+500)
  requireRejected(proc() = discard readFrame(fds[1],1024,nowMillis()+30))

when defined(hardwareRegression):
  proc nvmlFixture(library,mode:string) =
    # Require the known fixture marker before the production loader is called.
    let loaded=loadLib(library)
    doAssert loaded!=nil
    defer: unloadLib(loaded)
    type Marker=proc():cint {.cdecl.}
    let marker=symAddr(loaded,"ht_fixture_nvml")
    doAssert marker!=nil and cast[Marker](marker)()==20261207
    let uuid="GPU-fixture-0001"
    let clock=uuid & "/APPLICATION_CLOCKS_MHZ"
    let power=uuid & "/POWER_LIMIT_MW"
    let limits=Limits()
    var checks=0
    let verify:OwnershipCheck=proc() = inc checks
    var wanted=initHashSet[string]()
    if mode=="partial-temperature" or mode=="power":
      wanted.incl(power)
      var inv=discoverNvidia(verify,limits,wanted,true)
      defer:
        inv.api.close()
        inv.api.close()
      doAssert inv.controls.hasKey(power) and inv.controls.len==1
      doAssert inv.temperature==(if mode=="partial-temperature": newJNull() else: %85)
      doAssert inv.controls[power].read() == %100000
      requireRejected(proc() = discard inv.capabilities[power].resolve(limits,"max"))
      var journal:JsonNode
      var engine=initEngine(inv.controls,Journal(profile:newJNull()),
        proc(value:JsonNode) = journal=value,verify)
      var plan=initTable[string,Request]()
      plan[power]=inv.capabilities[power].resolve(limits,"min")
      discard engine.apply("silent",plan)
      doAssert inv.controls[power].read() == %50000 and journal["entries"].len==1
      discard engine.restore()
      doAssert inv.controls[power].read() == %100000 and checks>1
      return
    wanted.incl(clock)
    var inv=discoverNvidia(verify,limits,wanted,false)
    defer: inv.api.close()
    doAssert inv.controls.hasKey(clock) and inv.controls.len==1
    doAssert inv.telemetry.len==0
    let cap=inv.capabilities[clock]
    let request=cap.resolve(limits,"max")
    doAssert request.candidates == @[%"200,400",%"200,300",%"100,400",%"100,300"]
    var journal:JsonNode
    var engine=initEngine(inv.controls,Journal(profile:newJNull()),
      proc(value:JsonNode) = journal=value,verify)
    var plan=initTable[string,Request]()
    plan[clock]=request
    if mode=="adaptive":
      let result=engine.apply("performance",plan)
      doAssert result.selected[clock] == %"200,300"
      doAssert inv.controls[clock].read() == %"200,300"
      doAssert journal["entries"].len==1
      discard engine.restore()
    else:
      requireRejected(proc() = discard engine.apply("performance",plan))
    doAssert inv.controls[clock].read() == %"100,300"
    doAssert journal["entries"].len==0

  proc policyFixture(root,mode:string) =
    let manager=openFixtureManager("unix:path=" & root & "/bus",
      if mode=="pending-job": 2300 else: 40000)
    defer: manager.close()
    var state=openStateDir(root/"state")
    defer: state.close()
    var owner=initOwner(manager,state,{intel},true)
    let initial=owner.execute("status")
    doAssert not initial["claimed"].getBool()
    if mode=="other-owner":
      requireRejected(proc() = discard owner.execute("prepare-runtime"))
      doAssert not owner.execute("status")["claimed"].getBool()
      return
    if mode=="pending-job":
      requireRejected(proc() = manager.job(startUnit,autostart))
      return
    let held=state.lockState("intel.lock")
    try:
      requireRejected(proc() = discard owner.execute("prepare-runtime"))
      doAssert not owner.execute("status")["claimed"].getBool()
    finally: discard posix.close(held)
    let prepared=owner.execute("prepare-runtime")
    doAssert prepared["claimed"].getBool()
    doAssert prepared["autostart_unit"]["file"].getStr()=="disabled"
    doAssert owner.execute("prepare-boot")["autostart_unit"]["file"].getStr()=="enabled"
    if mode=="start-fails":
      requireRejected(proc() = discard owner.execute("activate"))
      doAssert owner.execute("status")["claimed"].getBool()
      return
    doAssert owner.execute("activate")["autostart_unit"]["active"].getStr()=="active"
    if mode=="deny-stop" or mode=="stop-lies":
      requireRejected(proc() = discard owner.execute("stop"))
      doAssert owner.execute("status")["claimed"].getBool()
      return
    if mode=="stopping":
      doAssert owner.execute("recover")["claimed"].getBool()
      return
    let stopped=owner.execute("stop")
    doAssert not stopped["claimed"].getBool()
    doAssert stopped["autostart_unit"]["active"].getStr()=="inactive"
    doAssert stopped["autostart_unit"]["file"].getStr()=="enabled"
    discard owner.execute("prepare-boot")
    discard owner.execute("activate")
    let released=owner.execute("disable")
    doAssert not released["claimed"].getBool()
    doAssert released["autostart_unit"]["file"].getStr()=="disabled"
    doAssert not state.readState("policy-owner.json")["claimed"].getBool()
    # The former provider is not a valid mutation/query target.
    requireRejected(proc() = manager.job(stopUnit,ppd))
    requireRejected(proc() = manager.files(disableUnit,ppd))

when defined(hardwareRegression):
  proc childTransportFixture() =
    # Self-exec only this fixture inside the disposable guest. Closing its
    # standard streams must not change the child capture/ownership contract.
    let argv = @[getAppFilename(), "child-output"]
    let env = @["LANG=C"]
    let ordinary = runChild(argv, env, 2000, maximum=1024)
    doAssert ordinary.outcome == childExited and ordinary.status == 7
    doAssert ordinary.output == "out" and ordinary.errors == "err"
    var saved = [-1.cint, -1.cint, -1.cint]
    var closed: ChildResult
    try:
      for i in 0..<saved.len:
        saved[i] = posix.dup(cint(i))
        doAssert saved[i] >= 3
        doAssert fcntl(saved[i], F_SETFD, FD_CLOEXEC) == 0
      for i in 0..<saved.len:
        doAssert posix.close(cint(i)) == 0
      closed = runChild(argv, env, 2000, maximum=1024)
    finally:
      for i in 0..<saved.len:
        if saved[i] >= 3:
          discard posix.dup2(saved[i], cint(i))
          discard posix.close(saved[i])
    doAssert closed.outcome == childExited and closed.status == 7
    doAssert closed.output == "out" and closed.errors == "err"

when isMainModule:
  try:
    let args=commandLineParams()
    when defined(hardwareRegression):
      if args == @["child-output"]:
        stdout.write("out")
        stderr.write("err")
        stdout.flushFile()
        stderr.flushFile()
        quit(7)
      if args == @["child-transport"]:
        childTransportFixture()
        quit(0)
      if args.len==3 and args[0]=="nvml":
        nvmlFixture(args[1],args[2])
        quit(0)
      if args.len==3 and args[0]=="policy":
        policyFixture(args[1],args[2])
        quit(0)
    if args == @["environment"]: echo environment()
    elif args.len==4 and args[0]=="plan": echo plan(args[1],args[2],args[3])
    elif args.len==3 and args[0]=="smi-path": echo resolveSmiPath(args[1],args[2])
    elif args.len==2 and args[0]=="device-policy": stdout.write(devicePolicy(args[1]))
    elif args.len==2 and args[0]=="state": stateFixture(args[1])
    elif args.len==2 and args[0]=="intel": intelFixture(args[1])
    elif args == @["rules"]: stdout.write(renderRules("/dev",strictJson(stdin.readAll())))
    elif args == @["socket"]: socketFixture()
    elif args.len==2 and args[0]=="picker":
      let reply=pickerReply(@["Allowed"],parseInt(args[1]),stdin.readAll())
      echo $(%*{"status":reply.status,"value":reply.value})
    else: quit(2)
  except CatchableError as err:
    stderr.writeLine(err.msg)
    quit(1)
