# Unified native desktop topology owner. All mutations and persistent state
# share output-refresh.lock with the session gamma controller. Read-only
# callers use the same direct transport but never acquire modeset authority.
import std/[algorithm,options,os,posix,sequtils,strutils,tables]
import desktop_picker_runtime,labwc_output_monitor,output_wayland,output_transaction,output_state,output_workspace

const
  systemctl="__INSTALLER_PATH_DIR_USR_BIN__/systemctl"
  notify="__INSTALLER_PATH_DIR_USR_BIN__/systemd-notify"
  compositor="__INSTALLER_PATH_DIR_USR_BIN__/labwc"
  defaultsPath="__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"
  target="labwc-session.target"
  dock="crystal-dock.service"
  waybar="waybar.service"
  keys=[
    "LABWC_OUTPUT_POLICY","LABWC_OUTPUT_INTERNAL_PREFIXES",
    "LABWC_OUTPUT_INTERNAL_PREFERRED_WIDTH","LABWC_OUTPUT_INTERNAL_PREFERRED_HEIGHT",
    "LABWC_OUTPUT_INTERNAL_PREFERRED_REFRESH_HZ",
    "LABWC_OUTPUT_EXTERNAL_PREFERRED_WIDTH","LABWC_OUTPUT_EXTERNAL_PREFERRED_HEIGHT",
    "LABWC_OUTPUT_EXTERNAL_PREFERRED_REFRESH_HZ","LABWC_OUTPUT_FALLBACK_REFRESH_HZ",
    "LABWC_OUTPUT_SCALE","LABWC_OUTPUT_INTERNAL_SCALE","LABWC_OUTPUT_EXTERNAL_SCALE",
    "LABWC_OUTPUT_HOTPLUG_DEBOUNCE_SECONDS","LABWC_OUTPUT_INTERNAL_REFRESH_DELAY_SECONDS",
    "LABWC_WORKSPACE_COUNT_INTERNAL","LABWC_WORKSPACE_COUNT_EXTERNAL","LABWC_ENABLE_WAYBAR"]

type
  Action=enum watch,sessionWatch,skipInitial,refresh,dpmsOff,dpmsOn,
    idleActive,restoreIdle,waitOutput,waitCurrent,menuOutput,help,invalidAction
  Outcome=enum settled,deferred,asleep,uncertain
  SettledObservation=object
    inventory:string
    policy:Policy
    untilTime:int64
  Engine=object
    store:StateStore
    policy:Policy
    initial:bool
    useEnvOverrides:bool
    dockHeld:bool
    sequence:uint64
    lastSettled:Option[SettledObservation]

{.emit: """
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <unistd.h>
static int oe_close_inherited(void) { return close_range(3,~0U,0); }
static int oe_pause(int fd,int timeout) {
    struct pollfd p={fd,POLLIN,0};
    int rc=poll(&p,1,timeout);
    return rc<0&&errno==EINTR?0:rc;
}
""".}
proc closeInherited():cint {.importc:"oe_close_inherited",nodecl.}
proc pauseRaw(fd,timeout:cint):cint {.importc:"oe_pause",nodecl.}

proc parseAction(args:seq[string]):Action =
  if args.len==0: return watch
  if args.len!=1: return invalidAction
  case args[0]
  of "--session-watch": sessionWatch
  of "--skip-initial-refresh": skipInitial
  of "--refresh": refresh
  of "--dpms-off": dpmsOff
  of "--dpms-on": dpmsOn
  of "--idle-topology-active": idleActive
  of "--restore-idle-topology": restoreIdle
  of "--wait-for-output": waitOutput
  of "--wait-for-current-output": waitCurrent
  of "--menu-output": menuOutput
  of "--help","-h": help
  else: invalidAction

proc failure(message:string) {.noreturn.} = raise newException(IOError,message)

proc now():int64 =
  let value=dpNow()
  if value<=0: failure("monotonic clock unavailable")
  value div 1000000

proc stopped():bool = dpCancel()!=0 or dpOutcomeUnknown()
proc remaining(deadline:int64):cint = cint(max(0'i64,min(30000'i64,deadline-now())))

proc policySettings(useEnvOverrides:bool):Policy =
  var data:string
  var meta:DesktopMeta
  if not dpMeta(defaultsPath,meta) or meta[3] notin [0'u64,uint64(getuid())]:
    failure("unsafe output policy file owner")
  if not dpRead(defaultsPath,Uid(meta[3]),65536,data,exact=0,forbidden=0o7022):
    failure("unsafe output policy file")
  var settings=initTable[string,string]()
  for raw in dpSettingsLines(data):
    let line=raw.strip()
    if line.len>4096: failure("output policy line exceeds bound")
    if line.len==0 or line.startsWith("#"): continue
    let eq=line.find('=')
    if eq<1: continue
    let key=line[0..<eq]
    if key notin keys: continue
    if key in settings: failure("duplicate output policy key")
    # desktop.conf is a literal assignment file. Preserve the existing
    # grammar for empty values and whitespace-delimited connector prefixes;
    # neither quotes nor backslashes cause shell evaluation.
    var value=line[eq+1..^1].strip()
    if value.len>=2 and value[0] in {'\'','"'} and value[^1]==value[0]:
      value=value[1..^2]
    if value.len>2048 or '\0' in value or '\r' in value or '\n' in value:
      failure("invalid output policy value")
    settings[key]=value
  # The session-watch service rereads the policy file, not its stale
  # EnvironmentFile copy. Explicit one-shot CLI overrides remain supported.
  if useEnvOverrides:
    for key in keys:
      if key notin ["LABWC_WORKSPACE_COUNT_INTERNAL","LABWC_WORKSPACE_COUNT_EXTERNAL"] and existsEnv(key):
        settings[key]=getEnv(key)
  policyFrom(settings)

proc command(args:seq[string];timeout=5000):DesktopResult =
  if stopped(): return (125,"")
  dpRun(args,outputMode=1,limit=65536,timeout=timeout,quiet=false)

proc ctl(args:seq[string];timeout=5000):DesktopResult =
  command(@[systemctl,"--user"] & args,timeout)

proc sessionActive(e:Engine):bool =
  not stopped() and not e.store.sessionClosing() and
    ctl(@["--quiet","is-active",target],3000).status==0

proc activeHeads(s:Snapshot):bool =
  s.heads.anyIt(it.enabled and it.current>=0)

proc pump(c:Client;deadline:int64):bool =
  if stopped() or now()>=deadline: return false
  let rc=c.waitEvents(dpSignalFd(),-1,remaining(deadline))
  if rc<0: failure("Wayland event connection lost")
  not stopped()

proc barrier(c:Client;deadline:int64):bool =
  if c.startBarrier()!=0: failure("cannot start Wayland inventory barrier")
  while c.barrierStatus()==0:
    if not c.pump(deadline): return false
  c.barrierStatus()==1

proc fresh(c:Client;timeout=3000):Option[Snapshot] =
  let deadline=now()+int64(timeout)
  if not c.barrier(deadline): return
  while c.generation()==0:
    if not c.pump(deadline): return
  some(c.snapshot())

proc dockState():string =
  let r=ctl(@["show","--property=ActiveState","--value",dock])
  if r.status!=0: return ""
  let value=r.output.strip()
  if value in ["active","activating","deactivating","failed","inactive","reloading"]: value else: ""

proc prepareDock(e:var Engine):bool =
  if not e.sessionActive(): return false
  var state=dockState()
  # At startup Crystal-Dock has an After= dependency on our READY. Joining
  # that pending start would deadlock. Defer and replan after readiness.
  if state=="activating":
    if e.initial: return false
    if ctl(@["start",dock],10000).status!=0: return false
    state=dockState()
  elif state=="deactivating":
    if ctl(@["stop",dock],10000).status!=0: return false
    state=dockState()
  if state=="active":
    e.dockHeld=true
    if ctl(@["stop",dock],10000).status!=0: return false
    state=dockState()
  if state in ["inactive","failed"]:
    e.dockHeld=true
    return true
  false

proc pause(e:Engine;ms:int):bool =
  let deadline=now()+int64(ms)
  while now()<deadline:
    if stopped() or e.store.sessionClosing(): return false
    let rc=pauseRaw(dpSignalFd(),remaining(deadline))
    if rc<0: return false
  not stopped() and not e.store.sessionClosing()

proc refreshChrome(e:var Engine;changed:bool;delay=300) =
  if e.initial or not e.sessionActive(): return
  if changed and not e.pause(delay): return
  if not e.sessionActive(): return
  if e.policy.waybar and changed:
    discard ctl(@["--no-block","start",waybar])
  let state=dockState()
  if not e.sessionActive(): return
  if state in ["inactive","failed"]:
    discard ctl(@["--no-block","start",dock])
  elif state=="active" and changed:
    discard ctl(@["--no-block","restart",dock])
  # Never replace a pending unit start/stop job with another restart.
  e.dockHeld=false

proc reconcileWorkspaces(e:Engine;s:Snapshot) =
  if not s.activeHeads() or not e.sessionActive(): return
  let home=dpHome()
  if home.len==0 or getEnv("HOME")!=home: failure("workspace account home mismatch")
  let count=if s.heads.anyIt(it.enabled and not e.policy.isInternal(it.name)):
    e.policy.externalWorkspaces else: e.policy.internalWorkspaces
  let fd=openWorkspace(home)
  defer: discard posix.close(fd)
  let original=loadWorkspace(fd)
  let next=workspaceRewrite(original,count)
  if next==original: return
  if not e.sessionActive(): return
  publishWorkspace(fd,original,next)
  # Never retire the previous XML after timeout, signal, failed reload or
  # concurrent editing. A retained recovery blocks further automatic edits.
  if not e.sessionActive() or command(@[compositor,"--reconfigure"],5000).status!=0:
    failure("workspace reload uncertain; retained previous configuration")
  acknowledgeWorkspace(fd,original,next)

proc publishTopology(e:var Engine;s:Snapshot):bool =
  if not s.activeHeads(): return false
  let text=snapshotText(s)
  let previous=e.store.read(StateFile.topology)
  if previous.isSome and previous.get()==text: return false
  result=chromeGeometryChanged(previous.get(""),text)
  e.store.write(StateFile.topology,text)

proc transaction(e:var Engine;c:Client;tx:var Transaction):Outcome =
  if not e.sessionActive(): return deferred
  # Revalidate after stopping chrome and immediately before submission.
  let latest=c.fresh()
  if latest.isNone or latest.get().generation!=tx.generation: return deferred
  if stopped() or e.store.sessionClosing(): return deferred
  # Restore and recovery may already have converged while the dock was
  # stopped. Never submit another compositor configuration in that case.
  if latest.get().matches(tx.wanted): return settled
  inc e.sequence
  let id = $getpid() & "-" & $e.sequence
  stderr.writeLine("transaction=" & id & " phase=begin monotonic_ms=" & $now() & " command=wayland-output")
  tx.begin(c,now())
  while tx.phase in [awaitingTest,awaitingAcknowledgement,awaitingObservation]:
    if not c.pump(tx.deadline):
      if tx.phase==awaitingTest: tx.phase=stale
      else: tx.phase=unknown
      break
    if stopped() or e.store.sessionClosing():
      tx.phase=if tx.phase==awaitingTest:stale else:unknown
      break
    tx.advance(c,now())
  stderr.writeLine("transaction=" & id & " phase=end monotonic_ms=" & $now() & " result=" & $tx.phase)
  case tx.phase
  of converged: settled
  of stale,txRejected: deferred
  else: uncertain

proc power(e:var Engine;c:Client;on:bool):Outcome =
  if not e.sessionActive(): return deferred
  let deadline=now()+5000
  var generation=0'u64
  while true:
    generation=c.generation()
    if generation!=0:
      let admitted=c.preparePower(generation,on)
      if admitted<0: return uncertain
      if admitted>0: break
    if not c.pump(deadline): return deferred
  while c.powerReady()==0:
    if not c.pump(deadline): return uncertain
  if c.powerReady()!=1 or not e.sessionActive(): return uncertain
  if not c.barrier(deadline) or c.generation()!=generation: return deferred
  if stopped() or e.store.sessionClosing(): return deferred
  if c.submitPower(generation)!=1: return uncertain
  while c.powerResult()==0:
    if not c.pump(deadline): return uncertain
  if c.powerResult()!=1 or c.finishPower()!=0: return uncertain
  settled

proc normal(e:var Engine;c:Client;observed:Snapshot):Outcome =
  let candidate=preparePlan(observed,e.policy,now())
  if candidate.isNone: return deferred
  var tx=candidate.get()
  if observed.matches(tx.wanted):
    let changed=e.publishTopology(observed)
    e.reconcileWorkspaces(observed)
    e.refreshChrome(changed)
    return settled
  if not e.prepareDock(): return deferred
  result=e.transaction(c,tx)
  if result!=settled: return
  let current=c.snapshot()
  discard e.publishTopology(current)
  e.reconcileWorkspaces(current)
  let internalOnly=current.heads.anyIt(it.enabled and e.policy.isInternal(it.name)) and
    not current.heads.anyIt(it.enabled and not e.policy.isInternal(it.name))
  e.refreshChrome(true,300+(if internalOnly:e.policy.internalDelayMs else:0))

proc restore(e:var Engine;c:Client;saved:Option[string]):Outcome =
  if not e.prepareDock(): return deferred
  # A previous partially submitted power transition is never replayed on an
  # uncertain connection. This invocation has a fresh admitted connection.
  let before=c.fresh()
  if before.isNone: return deferred
  let needEnable=not before.get().activeHeads()
  if not needEnable and e.power(c,true)!=settled: return uncertain
  let deadline=now()+5000
  var selected=none(Transaction)
  var observed=none(Snapshot)
  while now()<deadline and not stopped():
    if c.generation()!=0:
      observed=some(c.snapshot())
      if saved.isSome:
        selected=restorePlan(observed.get(),decodeIdle(saved.get()),now())
      else:
        selected=preparePlan(observed.get(),e.policy,now())
      if selected.isSome: break
    if not c.pump(deadline): break
  # A disconnected saved head is not evidence that every display vanished.
  # Only after the bounded observation interval and a complete new inventory
  # may the current connected topology replace the old saved geometry.
  if selected.isNone and c.generation()!=0:
    observed=some(c.snapshot())
    if observed.get().heads.len>0:
      selected=preparePlan(observed.get(),e.policy,now())
  if selected.isNone: return deferred
  var tx=selected.get()
  result=e.transaction(c,tx)
  if result!=settled: return
  if needEnable and e.power(c,true)!=settled: return uncertain
  let confirmed=c.fresh()
  if confirmed.isNone or not confirmed.get().matches(tx.wanted): return uncertain
  let current=confirmed.get()
  if not current.activeHeads(): return uncertain
  discard e.publishTopology(current)
  # Clear the idle record first. A crash between these two unlinks leaves
  # a recoverable orphan wake request, never a permanent sleeping marker.
  e.store.remove(StateFile.idle)
  e.store.remove(StateFile.restoreRequest)
  e.reconcileWorkspaces(current)
  e.refreshChrome(true)

proc duplicateObservation(previous:Option[SettledObservation]; inventory:string;
                          policy:Policy; published:Option[string]; stamp:int64):bool =
  if previous.isNone or published.isNone: return false
  let prior=previous.get()
  stamp<prior.untilTime and prior.inventory==inventory and
    prior.policy==policy and published.get()==inventory

proc reconcile(e:var Engine;action:Action;automatic=false):Outcome =
  # A previous success is reusable only after a fresh admission. Clear it
  # even on early returns, failed connection, lock or policy reads.
  let previous=e.lastSettled
  e.lastSettled=none(SettledObservation)
  if not e.sessionActive(): return deferred
  e.store.acquire(dpSignalFd())
  defer: e.store.release()
  if not e.sessionActive(): return deferred
  e.policy=policySettings(e.useEnvOverrides)
  let saved=e.store.read(StateFile.idle)
  let request=e.store.read(StateFile.restoreRequest)
  if saved.isSome: discard decodeIdle(saved.get())
  if request.isSome and request.get()!="restore\n": failure("invalid pending output restore request")
  if action==idleActive: return (if saved.isSome or request.isSome:asleep else:settled)
  if action==refresh and saved.isSome and request.isNone: return asleep
  if action==restoreIdle and request.isNone: return deferred
  if action==dpmsOff and (saved.isSome or request.isSome):
    return (if request.isSome:deferred else:asleep)
  if action==dpmsOn and saved.isSome and request.isNone:
    # Preserve the wake request even when the display is temporarily absent.
    e.store.write(StateFile.restoreRequest,"restore\n")
  let c=output_wayland.connect()
  defer: c.close()
  let initial=c.fresh()
  if initial.isNone: return deferred
  e.dockHeld=false
  # The subscriber and processed DRM stream can both report a transaction
  # that just converged. Under the shared lock, admit a fresh snapshot and
  # compare its full public inventory and policy, not connection-local slots
  # or serials. Never coalesce explicit refreshes or pending wake recovery.
  if automatic and action==refresh and saved.isNone and request.isNone and
      initial.get().activeHeads() and previous.isSome:
    let inventory=snapshotText(initial.get())
    if duplicateObservation(previous,inventory,e.policy,
                            e.store.read(StateFile.topology),now()):
      # Preserve the original deadline, never extend it on an echo.
      e.lastSettled=previous
      return settled
  try:
    if action==dpmsOff:
      if not initial.get().activeHeads() or not e.prepareDock(): return deferred
      let freshState=c.fresh()
      if freshState.isNone or freshState.get().generation!=initial.get().generation: return deferred
      let snapshot=idleSnapshot(freshState.get())
      # Publish wake intent first. A crash between writes must not leave
      # a sleeping marker without a power-off acknowledgement.
      e.store.write(StateFile.restoreRequest,"restore\n")
      e.store.write(StateFile.idle,snapshot)
      if e.power(c,false)!=settled: return uncertain
      e.store.remove(StateFile.restoreRequest)
      e.dockHeld=false
      return asleep
    if action==dpmsOn or request.isSome:
      if saved.isSome or request.isSome:
        return e.restore(c,saved)
      result=e.power(c,true)
      if result==settled:
        let current=c.fresh()
        if current.isNone or not current.get().activeHeads(): return uncertain
        let changed=e.publishTopology(current.get())
        e.refreshChrome(changed)
      return
    result=e.normal(c,initial.get())
    if automatic and result==settled and c.generation()!=0:
      let confirmed=c.snapshot()
      if confirmed.activeHeads():
        let inventory=snapshotText(confirmed)
        # Only remember a genuinely published result. The short window
        # covers delayed echoes without suppressing later genuine DRM events
        # or recovery of an independently failed chrome service.
        if e.store.read(StateFile.topology)==some(inventory):
          e.lastSettled=some(SettledObservation(inventory:inventory,policy:e.policy,
            untilTime:now()+int64(e.policy.debounceMs)+5000))
  finally:
    # Only an unambiguously awake session may recover chrome after failure.
    # An idle record or outstanding wake intent retains exclusive recovery.
    if e.dockHeld and not stopped() and not e.store.sessionClosing():
      if e.store.read(StateFile.idle).isNone and e.store.read(StateFile.restoreRequest).isNone:
        e.refreshChrome(false)

proc menuHead(s:Snapshot;policy:Policy;category:string):string =
  if category notin ["","INTERNAL","EXTERNAL"]: failure("invalid menu output class")
  var active=s.heads.filterIt(it.enabled and it.current>=0 and
    (category=="" or policy.isInternal(it.name)==(category=="INTERNAL")))
  active.sort(proc(a,b:Head):int =
    let pa=ord(a.x==0 and a.y==0)
    let pb=ord(b.x==0 and b.y==0)
    if pa!=pb: cmp(pb,pa) else: cmp(a.name,b.name))
  if active.len==0: failure("no active output for menu")
  active[0].name

proc waitReady(e:Engine):bool =
  let deadline=now()+10000
  var connection=none(Client)
  while not stopped() and not e.store.sessionClosing() and now()<deadline:
    try:
      connection=some(output_wayland.connect())
      break
    except IOError:
      # The session target may be active before its Wayland socket exists.
      # This bounded startup-only delay is interruptible by signalfd.
      if not e.pause(int(min(100'i64,max(0'i64,deadline-now())))): return false
  if connection.isNone: return false
  let c=connection.get()
  defer: c.close()
  while not stopped() and not e.store.sessionClosing() and now()<deadline:
    # Readiness is an observation only. The session watcher owns startup
    # and hotplug repair, including the no-active-head case.
    if c.generation()!=0 and c.snapshot().activeHeads(): return true
    if not c.pump(deadline): break
  false

proc inventoryChanged(previous:Option[Snapshot]; current:Snapshot):bool =
  # Serial-only updates on the same connection are not a topology change.
  # Include the complete mode inventory and protocol slots, not merely the
  # visible geometry: changed modes must still trigger policy evaluation.
  previous.isNone or previous.get().heads != current.heads

proc watcher(e:var Engine;action:Action):int =
  # Subscribe to both sources BEFORE observing or mutating the topology.
  # Keep a read-only event connection alive; each locked transaction opens
  # its own fresh connection so an uncertain request can never be reused.
  var drm=openDrm()
  defer: drm.close()
  let c=output_wayland.connect()
  defer: c.close()
  var due= -1'i64
  var first= -1'i64
  var retry= -1'i64
  var observed=0'u64
  var inventory=none(Snapshot)
  # Seed the subscriber before the first reconciliation. Its initial
  # advertisement is not another topology event.
  inventory=c.fresh()
  if inventory.isSome: observed=inventory.get().generation
  if action!=skipInitial:
    e.initial=action==sessionWatch
    var initial=deferred
    try: initial=e.reconcile(refresh,automatic=true)
    except CatchableError as err: stderr.writeLine("initial output reconciliation deferred: " & err.msg)
    if action==sessionWatch and not stopped():
      let message=if initial==settled:"Monitoring DRM and Wayland; output converged" else:"Monitoring DRM and Wayland; output deferred"
      if command(@[notify,"--ready","--status=" & message],5000).status!=0:
        return 1
      # Release After= jobs before joining a pending dock transaction.
      # A successful initial pass needs no unconditional second pass.
      if initial in [deferred,uncertain]: retry=now()+3000
    elif initial in [deferred,uncertain]: retry=now()+15000
    e.initial=false
  while not stopped() and not e.store.sessionClosing():
    let current=now()
    if (due>=0 and current>=due) or (due<0 and retry>=0 and current>=retry):
      due = -1;first = -1;retry = -1
      var outcome=uncertain
      try: outcome=e.reconcile(refresh,automatic=true)
      except CatchableError as err: stderr.writeLine("output reconciliation deferred: " & err.msg)
      if outcome in [deferred,uncertain]:
        # Slow recovery is for missing outputs or an outstanding wake request,
        # not a tight retry of a rejected modeset on a working desktop.
        if c.generation()==0 or not c.snapshot().activeHeads(): retry=now()+15000
        else:
          try:
            e.store.acquire(dpSignalFd(),100)
            try:
              if e.store.read(StateFile.restoreRequest).isSome: retry=now()+15000
            finally: e.store.release()
          except CatchableError: retry=now()+15000
      continue
    let deadline=if due>=0:due else:retry
    let timeout=if deadline<0: -1.cint else:remaining(deadline)
    let event=c.waitEvents(dpSignalFd(),drm.fd,timeout)
    if event<0: return 1
    if stopped(): break
    var changed=false
    if (event and 4)!=0: changed=drm.drain()
    if (event and 1)!=0 and c.generation()!=0 and c.generation()!=observed:
      observed=c.generation()
      try:
        let currentInventory=c.snapshot()
        # A new serial with identical inventory is not a new modeset
        # opportunity, even after a rejection or uncertain acknowledgement.
        if inventoryChanged(inventory,currentInventory):
          changed=true
        inventory=some(currentInventory)
      except CatchableError:
        # A partial or invalid inventory cannot establish a no-op.
        inventory=none(Snapshot)
        changed=true
    if changed:
      let stamp=now()
      if first<0: first=stamp
      due=min(stamp+int64(e.policy.debounceMs),first+int64(e.policy.debounceMs)+5000)
  0

proc usage():int =
  stderr.writeLine("usage: labwc-output-watch [--session-watch|--skip-initial-refresh|--refresh|--dpms-off|--dpms-on|--idle-topology-active|--restore-idle-topology|--wait-for-output|--wait-for-current-output|--menu-output]")
  64

proc selfTest():int =
  if parseAction(@[])!=watch or parseAction(@["--refresh"])!=refresh or
      parseAction(@["--session-watch"])!=sessionWatch or
      parseAction(@["--unknown"])!=invalidAction or
      parseAction(@["--refresh","--dpms-off"])!=invalidAction: return 1
  let mode=output_wayland.Mode(slot:0,width:1920,height:1080,mhz:60000)
  let panel=output_wayland.Head(name:"eDP-1",enabled:true,current:0,modes: @[mode],x:1920,scale:256)
  let external=output_wayland.Head(name:"DP-1",enabled:true,current:0,modes: @[mode],scale:256)
  let snapshot=Snapshot(generation:1,heads: @[panel,external])
  let policy=policyFrom(initTable[string,string]())
  let inventoryText=snapshotText(snapshot)
  let prior=some(SettledObservation(inventory:inventoryText,policy:policy,untilTime:5000))
  if not duplicateObservation(prior,inventoryText,policy,some(inventoryText),4999): return 1
  if duplicateObservation(prior,inventoryText,policy,some(inventoryText),5000) or
      duplicateObservation(prior,inventoryText,policy,none(string),4999) or
      duplicateObservation(prior,inventoryText,policy,some("different"),4999): return 1
  var alteredPolicy=policy
  inc alteredPolicy.debounceMs
  if duplicateObservation(prior,inventoryText,alteredPolicy,some(inventoryText),4999): return 1
  if not inventoryChanged(none(Snapshot),snapshot): return 1
  let serialOnly=Snapshot(generation:2,heads: @[panel,external])
  if inventoryChanged(some(snapshot),serialOnly): return 1
  var changedPanel=panel
  changedPanel.modes= @[output_wayland.Mode(slot:0,width:1920,height:1080,mhz:120000)]
  if not inventoryChanged(some(snapshot),Snapshot(generation:3,heads: @[changedPanel,external])):
    return 1
  if menuHead(snapshot,policy,"")!="DP-1" or menuHead(snapshot,policy,"INTERNAL")!="eDP-1":
    return 1
  if transactionSelfTest()!=0 or workspaceSelfTest()!=0: return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]: return selfTest()
  let action=parseAction(args)
  if action==help: discard usage();return 0
  if action==invalidAction: return usage()
  if getuid()==0 or geteuid()!=getuid() or getEnv("LABWC_SESSION_OWNER")!="desktop":
    failure("invalid desktop session owner")
  if closeInherited()!=0 or dpInit()!=0: failure("native output signal ownership failed")
  discard posix.umask(posix.Mode(0o077))
  var e=Engine(store:openStore(),useEnvOverrides:action!=sessionWatch)
  defer: e.store.close()
  if e.store.sessionClosing(): return 1
  # Both readiness spellings are read-only. In a PrivateUsers namespace
  # root-owned defaults may appear unmapped; never load policy for a probe.
  if action in [waitCurrent,waitOutput]: return (if e.waitReady():0 else:1)
  e.policy=policySettings(e.useEnvOverrides)
  case action
  of watch,sessionWatch,skipInitial: return watcher(e,action)
  of menuOutput:
    let c=output_wayland.connect()
    defer: c.close()
    let snapshot=c.fresh()
    if snapshot.isNone: return 1
    echo menuHead(snapshot.get(),e.policy,getEnv("LABWC_FUZZEL_OUTPUT_CLASS"))
    return 0
  of idleActive:
    try: return (if e.reconcile(action)==asleep:0 else:1)
    except CatchableError: return 0 # Unsafe idle state must block competing actions.
  of refresh,dpmsOff,dpmsOn,restoreIdle:
    let outcome=e.reconcile(action)
    return (if outcome in [settled,asleep] or (outcome==deferred and action==refresh): 0 else: 1)
  else: return usage()

when isMainModule:
  try: quit(main())
  except CatchableError as err:
    stderr.writeLine("labwc-output-watch: " & err.msg)
    quit(1)
