## Persistent hardware broker. No vendor library or hardware control module
## is linked. Fixed root children retain separate enforced AppArmor domains.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported hardware tuning broker target".}
import std/[json,os,posix,strutils]
import selection, state_store, transaction, broker_owner, broker_loop,
       local_socket, child_runner, root_guard, system_state

const
  runRoot="__INSTALLER_PATH_DIR_RUN__"
  procRoot="__INSTALLER_PATH_DIR_PROC__"
  sysRoot="__INSTALLER_PATH_DIR_SYS__"
  libexec="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__"
  configRoot="__INSTALLER_PATH_DIR_ETC__/hardware-tuning"
  stateRoot=runRoot & "/hardware-tuning"
  socketPath=stateRoot & "/control.sock"

let environment= @["PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__","LANG=C.UTF-8"]

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc watchdogIntervalMs():int64 =
  let raw=getEnv("WATCHDOG_USEC")
  if raw.len==0 or raw.len>20: return 0
  let pidEnv=getEnv("WATCHDOG_PID")
  if pidEnv.len>0 and pidEnv != $getpid(): return 0
  var usec=0'u64
  for ch in raw:
    if ch notin {'0'..'9'}: return 0
    let d=uint64(ord(ch)-ord('0'))
    if usec>(high(uint64)-d) div 10'u64: return 0
    usec=usec*10'u64+d
  if usec==0'u64: return 0
  let halfMs=usec div 2000'u64
  if halfMs<1000'u64: 1000'i64
  elif halfMs>30000'u64: 30000'i64
  else: int64(halfMs)

proc onAc():bool =
  var observed,battery:bool
  var count=0
  try:
    for kind,path in walkDir(sysRoot/"class/power_supply"):
      inc count
      if count>256: return false
      if kind notin {pcDir,pcLinkToDir}: continue
      try:
        let kind=readFixed(path/"type",128,trusted=false).strip()
        if kind=="Battery": battery=true
        elif kind in ["Mains","USB","USB_C","USB_PD","USB_PD_DRP","Wireless"]:
          observed=true
          if readFixed(path/"online",16,trusted=false).strip()=="1": return true
      except CatchableError: continue
  except CatchableError: return false
  not observed and not battery

proc main():int =
  if paramCount()!=0: return 2
  if getEnv("LISTEN_PID") != $getpid() or getEnv("LISTEN_FDS")!="1":
    fail("broker requires one systemd activation descriptor")
  admitRoot(procRoot,"hardware-tuning-broker",keepSocket=true)
  adoptListener(3,socketPath)
  delEnv("LISTEN_PID")
  delEnv("LISTEN_FDS")
  delEnv("LISTEN_FDNAMES")
  let notifyPath=getEnv("NOTIFY_SOCKET")
  if notifyPath.len notin 1..107: fail("broker requires systemd notification socket")
  var configDir=openStateDir(configRoot)
  defer: configDir.close()
  let config=brokerConfig(configDir.readState("broker.json",configuration=true))
  var state=openStateDir(stateRoot)
  defer: state.close()
  var reactor:Reactor
  var cleanup=false
  proc helper(argv:seq[string]; timeout:int):JsonNode =
    let pump:Pump=proc() =
      if reactor!=nil: reactor.pump()
    let stop:Cancelled=proc():bool = not cleanup and (reactor==nil or not reactor.closing) and root_guard.cancelled()
    let response=runChild(argv,environment,timeout,pump=pump,cancelled=stop)
    if response.outcome==childNotStarted:
      fail("fixed helper not started")
    if response.outcome!=childExited or response.status>=128:
      raise newException(OutcomeUnknown,"helper outcome unknown; service reconciliation required")
    var payload:JsonNode
    try: payload=strictJson(response.output)
    except CatchableError: raise newException(OutcomeUnknown,"invalid helper reply; outcome unknown")
    if payload.kind!=JObject or not payload.hasKey("ok") or payload["ok"].kind!=JBool:
      raise newException(OutcomeUnknown,"invalid helper envelope")
    if payload.hasKey("outcome_unknown") and payload["outcome_unknown"].kind==JBool and payload["outcome_unknown"].getBool():
      raise newException(OutcomeUnknown,"confined helper reported uncertain mutation; reconcile service cgroup")
    if response.status!=0 or not payload["ok"].getBool():
      if payload.hasKey("error") and payload["error"].kind==JString:
        fail(payload["error"].getStr())
      fail("fixed helper failed")
    if not payload.hasKey("result") or payload["result"].kind!=JObject:
      raise newException(OutcomeUnknown,"helper result missing")
    payload["result"]
  let workerEffect:WorkerEffect=proc(vendor:Vendor; op:WorkerOp; profile:Profile):JsonNode =
    # The separately privileged systemd/udev NVIDIA bootstrap owns device
    # policy publication. The worker verifies its native receipt before
    # NVML; a stale receipt faults the vendor without a broker-side reload.
    var argv= @[libexec/"hardware-tuning-worker",$vendor,workerName(op)]
    if op==workerApply: argv.add(profileName(profile))
    return helper(argv,25000)
  let policyEffect:PolicyEffect=proc(op:PolicyOp):JsonNode =
    helper(@[libexec/"hardware-tuning-policy",policyName(op)],50000)
  let saveEffect:StateEffect=proc(value:JsonNode) = state.writeState("controls.json",value)
  let seatEffect:BoolEffect=proc():bool = activeSeat(config.uid)
  let acEffect:BoolEffect=proc():bool = onAc()
  let effects=Effects(worker:workerEffect,policy:policyEffect,save:saveEffect,
    localSeat:seatEffect,onAc:acEffect)
  let broker=initBroker(config,effects)
  reactor=initReactor(broker,3)
  let wdMs=watchdogIntervalMs()
  reactor.run(state.readState("controls.json",missing=true),
    proc():bool =
      result = false
      if cancelled():
        cleanup=true
        return true
      result = false,
    proc()=notifyService(notifyPath,"READY=1\nSTATUS=policy ownership reconciled"),
    proc()=notifyService(notifyPath,"WATCHDOG=1"),
    wdMs)
  if broker.runtime.unknownChild or broker.runtime.recovery!={}: return 1
  0

when isMainModule:
  try: quit(main())
  except CatchableError as exc:
    stderr.writeLine("hardware-tuningd: " & exc.msg[0..<min(exc.msg.len,8192)])
    quit(1)
