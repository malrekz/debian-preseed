# Native topology planning, idle geometry and single-submission transaction
# state. Pure policy logic is shared with the existing isolated planner ABI.
import std/[algorithm,json,math,options,sequtils,sets,strutils,tables]
when isMainModule:
  import std/os
import output_wayland, output_topology

const
  transforms = ["normal","90","180","270","flipped","flipped-90","flipped-180","flipped-270"]
  maxState = 1048576

type
  Preference* = object
    width*,height*,refresh*: int
    scale*: int # Wayland wl_fixed units (1/256)
  Policy* = object
    layout*: string
    prefixes*: seq[string]
    internal*,external*: Preference
    fallback*,debounceMs*,internalDelayMs*,internalWorkspaces*,externalWorkspaces*: int
    waybar*: bool
  Geometry* = object
    name*: string
    enabled*: bool
    width*,height*,mhz*,x*,y*,transform*,scale*: int
  Phase* = enum prepared, awaitingTest, awaitingAcknowledgement, awaitingObservation,
                   converged, stale, txRejected, unknown
  Transaction* = object
    generation*: uint64
    rows*: seq[DesiredHead]
    wanted*: seq[Geometry]
    phase*: Phase
    deadline*: int64

proc invalid(message:string) {.noreturn.} = raise newException(ValueError,message)

proc uintValue(s:string;low,high:int):int =
  if s.len notin 1..6: invalid("invalid output policy integer")
  for ch in s:
    if ch notin {'0'..'9'}: invalid("invalid output policy integer")
  result=parseInt(s)
  if result notin low..high: invalid("output policy integer out of range")

proc optional(s:string):int =
  if s.len==0: -1 else: uintValue(s,1,999999)

proc fixedScale(s:string):int =
  if s.len notin 1..24: invalid("invalid output scale")
  var dots=0
  for ch in s:
    if ch=='.': inc dots
    elif ch notin {'0'..'9'}: invalid("invalid output scale")
  if dots>1: invalid("invalid output scale")
  let value=parseFloat(s)
  if not (value>=0.5 and value<=3): invalid("output policy scale out of range")
  int(round(value*256.0))

proc connector(name:string):bool =
  if name.len notin 1..256: return false
  for ch in name:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_','-','.'}: return false
  true

proc matchesPrefix(name,prefix:string):bool =
  name.len>prefix.len and name.startsWith(prefix) and
    name[prefix.len] in {'-','0'..'9'}

proc isInternal*(policy:Policy; name:string):bool =
  for prefix in policy.prefixes:
    if matchesPrefix(name,prefix): return true

proc hdmi(name:string):bool = matchesPrefix(name,"HDMI")
proc wired(name:string):bool = hdmi(name) or matchesPrefix(name,"DP") or matchesPrefix(name,"DisplayPort")

proc policyFrom*(settings:Table[string,string]):Policy =
  result.layout=settings.getOrDefault("LABWC_OUTPUT_POLICY","auto")
  if result.layout notin ["auto","external-only"]: invalid("unsupported output policy")
  result.prefixes=settings.getOrDefault("LABWC_OUTPUT_INTERNAL_PREFIXES","eDP LVDS DSI").splitWhitespace()
  if result.prefixes.len notin 1..16: invalid("invalid internal connector prefixes")
  for prefix in result.prefixes:
    if not connector(prefix): invalid("invalid internal connector prefix")
  proc pref(kind:string):Preference =
    let prefix="LABWC_OUTPUT_" & kind & "_"
    Preference(width:optional(settings.getOrDefault(prefix & "PREFERRED_WIDTH")),
               height:optional(settings.getOrDefault(prefix & "PREFERRED_HEIGHT")),
               refresh:optional(settings.getOrDefault(prefix & "PREFERRED_REFRESH_HZ")),
               scale:fixedScale(settings.getOrDefault(prefix & "SCALE",
                  settings.getOrDefault("LABWC_OUTPUT_SCALE","1"))))
  result.internal=pref("INTERNAL")
  result.external=pref("EXTERNAL")
  result.fallback=optional(settings.getOrDefault("LABWC_OUTPUT_FALLBACK_REFRESH_HZ"))
  result.debounceMs=1000*uintValue(settings.getOrDefault("LABWC_OUTPUT_HOTPLUG_DEBOUNCE_SECONDS","2"),0,30)
  result.internalDelayMs=1000*uintValue(settings.getOrDefault("LABWC_OUTPUT_INTERNAL_REFRESH_DELAY_SECONDS","1"),0,5)
  result.internalWorkspaces=uintValue(settings.getOrDefault("LABWC_WORKSPACE_COUNT_INTERNAL","4"),1,12)
  result.externalWorkspaces=uintValue(settings.getOrDefault("LABWC_WORKSPACE_COUNT_EXTERNAL","4"),1,12)
  let waybar=settings.getOrDefault("LABWC_ENABLE_WAYBAR","true").toLowerAscii()
  if waybar notin ["true","yes","1","on","false","no","0","off"]: invalid("invalid Waybar setting")
  result.waybar=waybar in ["true","yes","1","on"]

proc modeText*(mode:output_wayland.Mode):string =
  $mode.width & "x" & $mode.height & "@" & $(mode.mhz div 1000) &
    "." & align($(mode.mhz mod 1000),3,'0') & "Hz"

proc currentMode(head:output_wayland.Head):Option[output_wayland.Mode] =
  for mode in head.modes:
    if mode.slot==head.current: return some(mode)

proc scaleText(scale:int):string =
  formatFloat(float(scale)/256.0,ffDecimal,8).strip(leading=false,chars={'0'}).strip(leading=false,chars={'.'})

proc geometry*(head:output_wayland.Head):Geometry =
  result=Geometry(name:head.name,enabled:head.enabled)
  if not head.enabled: return
  let mode=head.currentMode()
  if mode.isNone or head.scale notin 1..2048 or head.transform notin 0..7:
    invalid("incomplete observed output geometry")
  let m=mode.get()
  result.width=m.width;result.height=m.height;result.mhz=m.mhz
  result.x=head.x;result.y=head.y;result.transform=head.transform;result.scale=head.scale

proc logicalSize(g:Geometry):string =
  if not g.enabled: return "-"
  if g.width<=0 or g.height<=0 or g.scale<=0 or g.transform notin 0..7:
    invalid("invalid logical geometry")
  let rotated=g.transform in [1,3,5,7]
  let w=if rotated:g.height else:g.width
  let h=if rotated:g.width else:g.height
  let lw=int(round(float(w)*256.0/float(g.scale)))
  let lh=int(round(float(h)*256.0/float(g.scale)))
  if lw notin 1..99999 or lh notin 1..99999: invalid("logical geometry out of range")
  $lw & "x" & $lh

proc snapshotText*(state:output_wayland.Snapshot):string =
  # Keep the existing Fuzzel/cache wire format while internal state is typed.
  var heads=state.heads
  heads.sort(proc(a,b:output_wayland.Head):int=cmp(a.name,b.name))
  for head in heads:
    if not connector(head.name): invalid("invalid output name")
    let g=head.geometry()
    result.add(head.name & "\n  Enabled: " & (if g.enabled:"yes" else:"no") & "\n")
    for mode in head.modes:
      let hz=modeText(mode).split('@')[1]
      var flags:seq[string]
      if mode.preferred: flags.add("preferred")
      if head.enabled and mode.slot==head.current: flags.add("current")
      result.add("  " & $mode.width & "x" & $mode.height & " px, " &
        hz[0..^3] & " Hz" & (if flags.len>0:" (" & flags.join(", ") & ")" else:"") & "\n")
    if g.enabled:
      result.add("  Position: " & $g.x & "," & $g.y & "\n  Transform: " &
        transforms[g.transform] & "\n  Scale: " & scaleText(g.scale) &
        "\n  Logical size: " & logicalSize(g) & "\n")
  if result.len>maxState: invalid("output snapshot exceeds publication bound")

# Chrome needs only the active geometry. A change to an advertised mode,
# a disconnected head, or the preferred flag alone must not tear down
# layer-shell surfaces or interrupt the compositor's frame cycle.
proc activeChromeGeometry(text:string):Table[string,JsonNode] =
  result=initTable[string,JsonNode]()
  for head in output_topology.snapshot(text)["heads"]:
    if head["enabled"].getStr()!="yes": continue
    let geometry=head["geometry"]
    if geometry.kind!=JObject: invalid("incomplete chrome geometry")
    result[head["name"].getStr()]=geometry
  if result.len==0: invalid("no active chrome geometry")

proc chromeGeometryChanged*(previous,current:string):bool =
  if previous==current: return false
  let next=activeChromeGeometry(current)
  if previous.len==0: return true
  try:
    return activeChromeGeometry(previous)!=next
  except CatchableError:
    # Old or incomplete cached snapshots cannot establish equality.
    return true

proc optionalJson(n:int):JsonNode =
  if n<0: newJNull() else: %n

proc matchingMode(head:output_wayland.Head; value:string):Option[output_wayland.Mode] =
  for mode in head.modes:
    if modeText(mode)==value: return some(mode)

proc preparePlan*(state:output_wayland.Snapshot; policy:Policy; now:int64):Option[Transaction] =
  if state.generation==0 or state.heads.len notin 1..64: return
  var input=newJArray()
  var names=initHashSet[string]()
  for head in state.heads:
    if not connector(head.name) or head.name in names: invalid("ambiguous output inventory")
    names.incl(head.name)
    let internal=policy.isInternal(head.name)
    let pref=if internal: policy.internal else: policy.external
    let current=head.currentMode()
    var modes=newJArray()
    for m in head.modes:
      modes.add(%*{"size":($m.width & "x" & $m.height),"value":modeText(m),
        "area":int64(m.width)*int64(m.height),"hz":float(m.mhz)/1000.0,
        "rounded_hz":(m.mhz+500) div 1000,"preferred":ord(m.preferred)})
    input.add(%*{"name":head.name,"internal":ord(internal),"hdmi":ord(hdmi(head.name)),
      "wired":ord(wired(head.name)),"scale":float(pref.scale)/256.0,
      "width":optionalJson(pref.width),"height":optionalJson(pref.height),
      "refresh":optionalJson(pref.refresh),"current":(if current.isSome:modeText(current.get()) else:""),
      "transform":(if head.enabled:transforms[head.transform] else:"normal"),"modes":modes})
  let plan=output_topology.plan(%*{"heads":input,"policy":policy.layout,
                                    "fallback":optionalJson(policy.fallback)})
  if plan.kind==JNull: return
  var selected=initTable[string,JsonNode]()
  var disabled=initHashSet[string]()
  for row in plan["plans"]: selected[row["name"].getStr()]=row
  for name in plan["disable"]: disabled.incl(name.getStr())
  if selected.len==0 or selected.len+disabled.len!=state.heads.len: invalid("incomplete native plan")
  var tx=Transaction(generation:state.generation,phase:prepared,deadline:now+15000)
  for head in state.heads:
    if head.name in selected:
      let row=selected[head.name]
      let current=head.currentMode()
      let mode=if row["mode"].kind==JNull:current else:head.matchingMode(row["mode"].getStr())
      if mode.isNone: return
      let m=mode.get()
      let pref=if policy.isInternal(head.name):policy.internal else:policy.external
      let pos=row["position"].getStr().split(',')
      let transform=if head.enabled:head.transform else:0
      let g=Geometry(name:head.name,enabled:true,width:m.width,height:m.height,mhz:m.mhz,
        x:parseInt(pos[0]),y:parseInt(pos[1]),transform:transform,scale:pref.scale)
      discard logicalSize(g)
      tx.wanted.add(g)
      tx.rows.add(DesiredHead(slot:int32(head.slot),enabled:1,mode:int32(m.slot),
        x:int32(g.x),y:int32(g.y),transform:int32(g.transform),scale:int32(g.scale)))
    elif head.name in disabled:
      tx.wanted.add(Geometry(name:head.name))
      tx.rows.add(DesiredHead(slot:int32(head.slot),mode: -1))
    else: invalid("output omitted by native plan")
  some(tx)

proc matches*(state:output_wayland.Snapshot; wanted:seq[Geometry]):bool =
  if state.generation==0 or state.heads.len!=wanted.len: return false
  var byName=initTable[string,Geometry]()
  for head in state.heads:
    if head.name in byName: return false
    byName[head.name]=head.geometry()
  var seen=initHashSet[string]()
  for g in wanted:
    if g.name in seen or not byName.hasKey(g.name) or byName[g.name]!=g: return false
    seen.incl(g.name)
  true

proc begin*(tx:var Transaction; c:Client; now:int64) =
  if tx.phase!=prepared: invalid("output transaction already submitted")
  if now>=tx.deadline or c.generation()!=tx.generation:
    tx.phase=stale;return
  # A nonmutating compositor test precedes every actual modeset. The
  # existing generation must remain valid through both one-shot requests.
  case c.submit(tx.generation,tx.rows,testOnly=true)
  of 0:
    tx.phase=if c.snapshot().matches(tx.wanted):converged else:unknown
  of 1:
    tx.phase=awaitingTest
    tx.deadline=now+3000
  else:
    # Never assume a library failure means the compositor saw nothing.
    tx.phase=unknown

proc advance*(tx:var Transaction; c:Client; now:int64) =
  if tx.phase==awaitingTest:
    # No actual output configuration has been submitted in this phase.
    case c.acknowledgement()
    of pending:
      if now>=tx.deadline: tx.phase=stale
    of succeeded:
      if c.finish()!=0: tx.phase=unknown;return
      if now>=tx.deadline or c.generation()!=tx.generation:
        tx.phase=stale;return
      case c.submit(tx.generation,tx.rows)
      of 0: tx.phase=if c.snapshot().matches(tx.wanted):converged else:unknown
      of 1:
        tx.phase=awaitingAcknowledgement
        tx.deadline=now+5000
      else: tx.phase=unknown
    of output_wayland.rejected:
      tx.phase=if c.finish()==0:txRejected else:unknown
    of cancelled:
      tx.phase=if c.finish()==0:stale else:unknown
    of connectionLost: tx.phase=unknown
    # Always return to the event loop: no second apply and no immediate retry.
    return
  if tx.phase==awaitingAcknowledgement:
    case c.acknowledgement()
    of pending:
      if now>=tx.deadline: tx.phase=unknown
    of succeeded:
      if c.finish()!=0: tx.phase=unknown;return
      tx.phase=awaitingObservation
      tx.deadline=now+2000
    of output_wayland.rejected:
      tx.phase=if c.finish()==0:txRejected else:unknown
    of cancelled:
      tx.phase=if c.finish()==0:stale else:unknown
    of connectionLost: tx.phase=unknown
  if tx.phase==awaitingObservation:
    if c.generation()!=0 and c.snapshot().matches(tx.wanted): tx.phase=converged
    elif now>=tx.deadline: tx.phase=unknown
  # Terminal states are immutable. Reconciliation must take a new snapshot.

proc idleSnapshot*(state:output_wayland.Snapshot):string =
  var heads=state.heads
  heads.sort(proc(a,b:output_wayland.Head):int=cmp(a.name,b.name))
  var active=0
  result="v1\n"
  for head in heads:
    let g=head.geometry()
    if not g.enabled: result.add(g.name & "\tno\t-\t-\t-\t-\t-\n");continue
    inc active
    result.add(g.name & "\tyes\t" & modeText(head.currentMode().get()) & "\t" &
      scaleText(g.scale) & "\t" & $g.x & "," & $g.y & "\t" & transforms[g.transform] &
      "\t" & logicalSize(g) & "\n")
  if active==0 or result.len>65536: invalid("cannot save idle topology without an active output")

proc decodeIdle*(data:string):seq[Geometry] =
  if data.len==0 or data.len>65536 or '\0' in data or not data.endsWith("\n"):
    invalid("invalid idle state")
  let lines=data.splitLines()
  if lines.len<2 or lines[0]!="v1": invalid("invalid idle state version")
  var names=initHashSet[string]()
  var active=0
  for i in 1..<lines.len:
    if i==lines.high and lines[i].len==0: break
    let row=lines[i].split('\t')
    if row.len!=7 or not connector(row[0]) or row[0] in names or result.len>=64:
      invalid("invalid idle head")
    names.incl(row[0])
    if row[1]=="no":
      if row[2..^1] != @["-","-","-","-","-"]: invalid("invalid disabled idle head")
      result.add(Geometry(name:row[0]));continue
    if row[1]!="yes" or row[5] notin transforms: invalid("invalid idle geometry")
    let parts=row[2].split('@')
    if parts.len!=2 or not parts[1].endsWith("Hz"): invalid("invalid idle mode")
    let size=parts[0].split('x')
    let pos=row[4].split(',')
    if size.len!=2 or pos.len!=2: invalid("invalid idle geometry")
    let hz=parseFloat(parts[1][0..^3])
    if not(hz>0 and hz<=999999): invalid("invalid idle refresh")
    let scale=parseFloat(row[3])
    if not(scale>0 and scale<=8): invalid("invalid idle scale")
    let x=parseBiggestInt(pos[0]);let y=parseBiggestInt(pos[1])
    if x<low(int32).int64 or x>high(int32).int64 or y<low(int32).int64 or y>high(int32).int64:
      invalid("invalid idle position")
    let g=Geometry(name:row[0],enabled:true,width:uintValue(size[0],1,99999),
      height:uintValue(size[1],1,99999),mhz:int(round(hz*1000.0)),x:int(x),y:int(y),
      transform:transforms.find(row[5]),scale:int(round(scale*256.0)))
    # The former owner recorded compositor-reported scale at its available
    # textual precision. Admit the saved logical size only when it matches
    # the reconstructed wl_fixed geometry (within one rounding pixel).
    let expected=logicalSize(g).split('x')
    let actual=row[6].split('x')
    if actual.len!=2 or abs(uintValue(actual[0],1,99999)-parseInt(expected[0]))>1 or
        abs(uintValue(actual[1],1,99999)-parseInt(expected[1]))>1:
      invalid("idle logical geometry mismatch")
    result.add(g);inc active
  if active==0: invalid("idle topology contains no active head")

proc restorePlan*(state:output_wayland.Snapshot; saved:seq[Geometry]; now:int64):Option[Transaction] =
  # Restoration rebinds stable connector/mode identity to the fresh generation,
  # never to a serialized protocol object ID or stale slot.
  var byName=initTable[string,Geometry]()
  # Only restore the outputs that were active before idle. A newly active
  # connector must not be disabled merely because a saved row was disabled.
  for g in saved:
    if g.enabled: byName[g.name]=g
  for g in saved:
    if g.enabled and not state.heads.anyIt(it.name==g.name): return
  if state.heads.len notin 1..64 or state.generation==0: return
  var tx=Transaction(generation:state.generation,phase:prepared,deadline:now+15000)
  for head in state.heads:
    let g=byName.getOrDefault(head.name,head.geometry())
    tx.wanted.add(g)
    if not g.enabled:
      tx.rows.add(DesiredHead(slot:int32(head.slot),mode: -1))
      continue
    var slot= -1
    for m in head.modes:
      if m.width==g.width and m.height==g.height and m.mhz==g.mhz:
        slot=m.slot;break
    if slot<0: return
    tx.rows.add(DesiredHead(slot:int32(head.slot),enabled:1,mode:int32(slot),
      x:int32(g.x),y:int32(g.y),transform:int32(g.transform),scale:int32(g.scale)))
  some(tx)

proc transactionSelfTest*():int =
  if not topologyPlanningSelfTest():return 1
  let mode=output_wayland.Mode(slot:0,width:1920,height:1080,mhz:60000,preferred:true)
  let panel=output_wayland.Head(name:"eDP-1",slot:0,enabled:true,current:0,
    scale:256,modes: @[mode])
  let external=output_wayland.Head(name:"DP-1",slot:1,enabled:false,current: -1,modes: @[mode])
  let state=output_wayland.Snapshot(generation:1,heads: @[panel,external])
  let policy=policyFrom(initTable[string,string]())
  let plan=preparePlan(state,policy,100)
  if plan.isNone or plan.get().rows.len!=2 or plan.get().wanted[0].enabled or
      not plan.get().wanted[1].enabled: return 1
  if decodeIdle(idleSnapshot(state)) != @[panel.geometry(),external.geometry()]:
    # Idle format is sorted by connector rather than protocol slot order.
    if decodeIdle(idleSnapshot(state)) != @[external.geometry(),panel.geometry()]: return 1
  if state.matches(@[panel.geometry(),panel.geometry()]): return 1
  let before=snapshotText(state)
  var inventory=state
  inventory.heads[0].modes = @[mode,
    output_wayland.Mode(slot:1,width:1280,height:720,mhz:60000)]
  if before==snapshotText(inventory) or chromeGeometryChanged(before,snapshotText(inventory)): return 1
  inventory.heads[0].x=100
  if not chromeGeometryChanged(before,snapshotText(inventory)): return 1
  let restored=restorePlan(state,decodeIdle(idleSnapshot(state)),100)
  if restored.isNone or not state.matches(restored.get().wanted): return 1
  let missing=output_wayland.Snapshot(generation:2,heads: @[external])
  if restorePlan(missing,decodeIdle(idleSnapshot(state)),100).isSome: return 1
  if transportSelfTest()!=0: return 1
  0

when isMainModule:
  if commandLineParams() != @["--installer-self-test"]: quit(64)
  quit(transactionSelfTest())
