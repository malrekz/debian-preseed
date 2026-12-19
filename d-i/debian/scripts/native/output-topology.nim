# Deterministic output planning ABI. No filesystem, Wayland or process I/O.
# The existing transaction owner supplies one observed snapshot and owns all
# modeset, rollback, lock, idle and topology publication operations.
import std/[algorithm,json,math,sets,strutils]

const maxInput = 2*1024*1024
const maxSnapshot = 1024*1024
const transforms = ["normal","90","180","270","flipped","flipped-90","flipped-180","flipped-270"]

type
  Mode=object
    value,size:string
    area:int64
    hz:float
    rounded:int
    preferred:bool
  Head=object
    name,current,transform:string
    internal,hdmi,wired:bool
    scale:float
    width,height,refresh:int
    modes:seq[Mode]

proc invalid() {.noreturn.}=raise newException(ValueError,"invalid output topology snapshot")
proc number(node:JsonNode):float =
  case node.kind
  of JInt:float(node.getBiggestInt())
  of JFloat:node.getFloat()
  else:invalid()
proc optional(node:JsonNode):int =
  if node.kind==JNull:return -1
  if node.kind!=JInt or node.getBiggestInt() notin 0..999999:invalid()
  node.getInt()
proc flag(node:JsonNode):bool =
  if node.kind!=JInt or node.getInt() notin 0..1:invalid()
  node.getInt()==1
proc connector(name:string):bool =
  if name.len notin 1..256:return false
  for c in name:
    if c notin {'A'..'Z','a'..'z','0'..'9','.','_','-'}:return false
  true
proc decimal(value:string):bool =
  if value.len notin 1..32:return false
  var point=false
  var digits=0
  for c in value:
    if c=='.' and not point and digits>0:point=true;digits=0
    elif c in {'0'..'9'}:inc digits
    else:return false
  digits>0
proc dimensions(value:string):tuple[w,h:int] =
  # Each dimension contains at most five decimal digits. Parse once without
  # substring, sequence or general integer-parser allocations.
  if value.len notin 3..11:return (0,0)
  var digits=0
  var number=0
  var width=0
  var separator=false
  for ch in value:
    if ch=='x':
      if separator or digits==0:return (0,0)
      width=number
      separator=true
      digits=0
      number=0
    elif ch in {'0'..'9'}:
      if digits==5:return (0,0)
      inc digits
      number=number*10+ord(ch)-ord('0')
    else:return (0,0)
  if not separator or digits==0:return (0,0)
  return (width,number)
proc modeWidth(mode,transform:string;scale:float):int =
  if not mode.endsWith("Hz"):return 0
  let fields=mode[0..^3].split('@')
  if fields.len!=2 or not decimal(fields[1]):return 0
  let hz=parseFloat(fields[1])
  if not (hz>0 and hz<=999999):return 0
  let (w,h)=dimensions(fields[0])
  if w<=0 or h<=0 or transform notin transforms or not (scale>0 and scale<=8):return 0
  let rotated=transform in ["90","270","flipped-90","flipped-270"]
  let logicalW=float(if rotated:h else:w)/scale+0.5
  let logicalH=float(if rotated:w else:h)/scale+0.5
  if logicalW<1 or logicalH<1 or logicalW>=100000 or logicalH>=100000:return 0
  int(logicalW)
proc betterMode(candidate,current:Mode;target:int):bool =
  let distance=if target<0:0 else:abs(candidate.rounded-target)
  let previous=if target<0:0 else:abs(current.rounded-target)
  return distance<previous or (distance==previous and candidate.hz>current.hz)

proc betterArea(candidate,current:Mode;target:int):bool =
  return candidate.area>current.area or
    (candidate.area==current.area and betterMode(candidate,current,target))

proc chooseMode(head:Head;fallback:int):string =
  # Keep indices into the admitted mode list. Exact refresh, first preferred
  # and stable tie-breaking have the same precedence as the former lists.
  if head.modes.len==0:return ""
  if head.width>=0 and head.height>=0:
    let size = $head.width & "x" & $head.height
    var preferred = -1
    var best = -1
    for i,m in head.modes:
      if m.size!=size:continue
      if head.refresh>=0 and m.rounded==head.refresh:return m.value
      if preferred<0 and m.preferred:preferred=i
      if best<0 or betterMode(m,head.modes[best],fallback):best=i
    if preferred>=0:return head.modes[preferred].value
    if best>=0:return head.modes[best].value
  for m in head.modes:
    if m.preferred:
      if fallback<0 or m.rounded>=fallback:return m.value
      break
  var largest = -1
  var qualified = -1
  for i,m in head.modes:
    if largest<0 or betterArea(m,head.modes[largest],fallback):largest=i
    if fallback>=0 and m.rounded>=fallback and
        (qualified<0 or betterArea(m,head.modes[qualified],fallback)):
      qualified=i
  if qualified>=0:return head.modes[qualified].value
  return head.modes[largest].value

proc decodeHead(node:JsonNode):Head =
  if node.kind!=JObject:invalid()
  result.name=node["name"].getStr()
  if not connector(result.name):invalid()
  result.internal=flag(node["internal"])
  result.hdmi=flag(node["hdmi"])
  result.wired=flag(node["wired"])
  result.scale=number(node["scale"])
  if not (result.scale>=0.5 and result.scale<=3):invalid()
  result.width=optional(node["width"])
  result.height=optional(node["height"])
  result.refresh=optional(node["refresh"])
  result.current=node["current"].getStr()
  result.transform=node["transform"].getStr()
  if result.transform.len==0:result.transform="normal"
  if result.transform notin transforms:invalid()
  let modes=node["modes"]
  if modes.kind!=JArray or modes.len>512:invalid()
  result.modes=newSeqOfCap[Mode](modes.len)
  for m in modes:
    if m.kind!=JObject:invalid()
    let size=m["size"].getStr()
    let value=m["value"].getStr()
    let (w,h)=dimensions(size)
    let hz=number(m["hz"])
    let area=m["area"].getBiggestInt()
    let rounded=optional(m["rounded_hz"])
    if w<1 or h<1 or not (hz>0 and hz<=999999) or area!=int64(w)*int64(h) or rounded!=int(hz+0.5) or
        not value.startsWith(size & "@") or modeWidth(value,"normal",1)==0:invalid()
    if parseFloat(value[size.len+1..^3])!=hz:invalid()
    result.modes.add(Mode(value:value,size:size,hz:hz,area:area,rounded:rounded,preferred:flag(m["preferred"])))
proc plan*(node:JsonNode):JsonNode =
  if node.kind!=JObject:invalid()
  let fallback=optional(node["fallback"])
  let policy=node["policy"].getStr()
  let rawHeads=node["heads"]
  if rawHeads.kind!=JArray or rawHeads.len>64:invalid()
  var heads=newSeqOfCap[Head](rawHeads.len)
  var ordered=newSeqOfCap[tuple[name:string,index:int]](rawHeads.len)
  var names=initHashSet[string](max(1,rawHeads.len))
  for raw in rawHeads:
    let head=decodeHead(raw)
    if head.name in names:invalid()
    names.incl(head.name)
    ordered.add((name:head.name,index:heads.len))
    heads.add(head)
  ordered.sort(proc(a,b:tuple[name:string,index:int]):int=cmp(a.name,b.name))
  # Sort only connector identities, never copy nested mode sequences. The
  # two ordered passes keep HDMI before other wired outputs.
  var selected=newSeqOfCap[int](heads.len)
  for hdmiFirst in [true,false]:
    for entry in ordered:
      let i=entry.index
      if not heads[i].internal and heads[i].wired and heads[i].hdmi==hdmiFirst:
        selected.add(i)
  if selected.len==0:
    var firstInternal = -1
    for entry in ordered:
      if heads[entry.index].internal:
        firstInternal=entry.index
        break
    if policy=="auto" and firstInternal>=0:selected.add(firstInternal)
    for entry in ordered:
      if not heads[entry.index].internal:selected.add(entry.index)
    if selected.len==0 and firstInternal>=0:selected.add(firstInternal)
  if selected.len==0:return newJNull()
  var plans=newJArray()
  var disabled=newJArray()
  var included:array[64,bool]
  var x=0
  for i in selected:
    template head:untyped=heads[i]
    let mode=chooseMode(head,fallback)
    let geometry=if mode.len>0:mode else:head.current
    let width=modeWidth(geometry,head.transform,head.scale)
    if width<=0:return newJNull()
    plans.add(%*{"name":head.name,"mode":(if mode.len==0:newJNull() else: %mode),"position":($x & ",0")})
    included[i]=true
    x+=width
  for i,head in heads:
    if not included[i]:disabled.add(%head.name)
  return %*{"plans":plans,"disable":disabled}

proc plan*(input:string):JsonNode =
  if input.len==0 or input.len>maxInput: invalid()
  plan(parseJson(input))

proc topologyPlanningSelfTest*():bool =
  # Equal rounded refreshes must preserve the first exact match; otherwise
  # the first preferred mode wins before the closest/highest refresh.
  var head=Head(width:1920,height:1080,refresh:60,modes: @[
    Mode(value:"first",size:"1920x1080",area:2073600,hz:60.0,rounded:60),
    Mode(value:"second",size:"1920x1080",area:2073600,hz:60.4,rounded:60,preferred:true),
    Mode(value:"large",size:"3840x2160",area:8294400,hz:80.0,rounded:80),
    Mode(value:"large-fast",size:"3840x2160",area:8294400,hz:90.0,rounded:90)])
  if chooseMode(head,60)!="first":return false
  head.refresh=59
  if chooseMode(head,60)!="second":return false
  head.modes[1].preferred=false
  if chooseMode(head,60)!="second":return false
  head.width = -1
  head.height = -1
  head.modes[0].preferred=true
  if chooseMode(head,75)!="large" or chooseMode(head,200)!="large-fast":return false
  if dimensions("00001x00002")!=(1,2) or dimensions("1xx2")!=(0,0) or
      dimensions("123456x1")!=(0,0):return false
  var nodes=newJArray()
  for (name,internal,hdmi,wired) in [("DP-1",0,0,1),("eDP-2",1,0,0),
      ("HDMI-A-2",0,1,1),("HDMI-A-1",0,1,1),("eDP-1",1,0,0),("VIRTUAL-1",0,0,0)]:
    nodes.add(%*{"name":name,"internal":internal,"hdmi":hdmi,"wired":wired,
      "scale":1,"width":newJNull(),"height":newJNull(),"refresh":newJNull(),
      "current":"","transform":"normal","modes":[{"size":"1920x1080",
      "value":"1920x1080@60.000Hz","area":2073600,"hz":60,"rounded_hz":60,"preferred":1}]})
  let wiredPlan=plan(%*{"heads":nodes,"policy":"auto","fallback":newJNull()})
  if wiredPlan.kind!=JObject or wiredPlan["plans"].len!=3 or
      wiredPlan["plans"][0]["name"].getStr()!="HDMI-A-1" or
      wiredPlan["plans"][1]["name"].getStr()!="HDMI-A-2" or
      wiredPlan["plans"][2]["name"].getStr()!="DP-1" or
      wiredPlan["plans"][2]["position"].getStr()!="3840,0" or
      wiredPlan["disable"]!=(%*["eDP-2","eDP-1","VIRTUAL-1"]):return false
  for node in nodes.items:node["wired"] = %0
  let automatic=plan(%*{"heads":nodes,"policy":"auto","fallback":newJNull()})
  if automatic["plans"].len!=5 or automatic["plans"][0]["name"].getStr()!="eDP-1" or
      automatic["plans"][1]["name"].getStr()!="DP-1" or automatic["disable"]!=(%*["eDP-2"]):return false
  let external=plan(%*{"heads":nodes,"policy":"external-only","fallback":newJNull()})
  return external["plans"].len==4 and external["plans"][0]["name"].getStr()=="DP-1" and
    external["disable"]==(%*["eDP-2","eDP-1"])

# One bounded scan of wlr-randr text. Preserve connector order and distinguish
# explicit geometry from derived logical size. Never silently lose a head.
proc positionValid(value:string):bool =
  let parts=value.split(',')
  if parts.len!=2:return false
  for part in parts:
    if part.len notin 1..11:return false
    let start=if part[0]=='-':1 else:0
    if start==part.len:return false
    for i in start..<part.len:
      if part[i] notin {'0'..'9'}:return false
    let coordinate=parseBiggestInt(part)
    if coordinate<int64(low(int32)) or coordinate>int64(high(int32)):return false
  true

proc logicalValid(value:string):bool =
  let (w,h)=dimensions(value)
  w>0 and h>0

proc modeRow(line:string):JsonNode =
  let words=line.splitWhitespace()
  if words.len<4 or words[1]!="px," or words[3]!="Hz":invalid()
  let (w,h)=dimensions(words[0])
  if w<=0 or h<=0 or not decimal(words[2]):invalid()
  let hz=parseFloat(words[2])
  if not (hz>0 and hz<=999999) or int(hz+0.5)>999999:invalid()
  let flags=if words.len>4:words[4..^1].join(" ") else:""
  if flags.len>256:invalid()
  if flags.len>0 and (not flags.startsWith("(") or not flags.endsWith(")")):invalid()
  var names:seq[string]
  if flags.len>0:
    for word in flags[1..^2].split(','):names.add(word.strip())
  %*{"area":int64(w)*int64(h),"flags":flags,"hz":hz,
     "preferred":ord("preferred" in names),"rounded_hz":int(hz+0.5),
     "size":words[0],"value":words[0] & "@" & words[2] & "Hz",
     "current":("current" in names)}

proc snapshot*(input:string):JsonNode =
  if input.len==0 or input.len>maxSnapshot or '\0' in input:invalid()
  var heads=newJArray()
  var names=initHashSet[string]()
  var seen=initHashSet[string]()
  var geometry,modes:JsonNode
  var currentMode=""
  var explicitMode=""
  var currentSeen=false
  var explicitSeen=false
  var modeCount=0
  proc finish() =
    if geometry==nil:return
    if "Enabled" notin seen:invalid()
    if currentSeen and explicitSeen and currentMode!=explicitMode:
      let a=currentMode[0..^3].split('@')
      let b=explicitMode[0..^3].split('@')
      if a.len!=2 or b.len!=2 or a[0]!=b[0] or abs(parseFloat(a[1])-parseFloat(b[1]))>=0.01:invalid()
    let mode=if explicitSeen:explicitMode else:currentMode
    if mode.len>0:geometry["mode"] = %mode
    var complete=geometry["enabled"].getStr()=="no"
    if not complete:
      let scaleText=geometry["scale"].getStr()
      let transform=geometry["transform"].getStr()
      let position=geometry["position"].getStr()
      if decimal(scaleText) and transform in transforms and positionValid(position):
        let scale=parseFloat(scaleText)
        let width=modeWidth(mode,transform,scale)
        if width>0:
          if geometry["logical_size"].kind==JNull:
            let otherTransform=if transform in ["90","270","flipped-90","flipped-270"]:"normal" else:"90"
            let height=modeWidth(mode,otherTransform,scale)
            if height>0:geometry["logical_size"] = %($width & "x" & $height)
          complete=logicalValid(geometry["logical_size"].getStr())
    heads.add(%*{"name":geometry["name"],"enabled":geometry["enabled"],
                 "geometry":(if complete:geometry else:newJNull()),"modes":modes})
    geometry=nil

  for original in input.splitLines():
    if original.len>4096:invalid()
    if original.strip().len==0:continue
    if original[0] notin {' ','\t'}:
      finish()
      let fields=original.splitWhitespace()
      if fields.len==0 or not connector(fields[0]) or fields[0] in names or heads.len>=64:invalid()
      names.incl(fields[0])
      seen.clear()
      geometry = %*{"name":fields[0],"enabled":"no","mode":newJNull(),
                   "scale":newJNull(),"position":newJNull(),"transform":newJNull(),"logical_size":newJNull()}
      modes=newJArray()
      currentMode="";explicitMode=""
      currentSeen=false;explicitSeen=false
      modeCount=0
      continue
    if geometry==nil:invalid()
    let line=original.strip()
    if line.len>0 and line[0] in {'0'..'9'} and " px," in line:
      inc modeCount
      if modeCount>512:invalid()
      let mode=modeRow(line)
      if mode["current"].getBool():
        if currentSeen:invalid()
        currentSeen=true
        currentMode=mode["value"].getStr()
      mode.delete("current")
      modes.add(mode)
      continue
    let colon=line.find(':')
    if colon<0:continue
    let label=line[0..<colon]
    let value=line[colon+1..^1].strip()
    if label notin ["Enabled","Position","Scale","Transform","Logical size","Current mode"]:continue
    if label in seen:invalid()
    seen.incl(label)
    case label
    of "Enabled":
      let enabled=value.toLowerAscii()
      if enabled notin ["yes","no"]:invalid()
      geometry["enabled"] = %enabled
    of "Position":
      let pieces=value.split(',')
      if pieces.len!=2:invalid()
      let normalized=pieces[0].strip() & "," & pieces[1].strip()
      if not positionValid(normalized):invalid()
      geometry["position"] = %normalized
    of "Scale":
      if not decimal(value):invalid()
      let scale=parseFloat(value)
      if not (scale>0 and scale<=8):invalid()
      geometry["scale"] = %value
    of "Transform":
      if value notin transforms:invalid()
      geometry["transform"] = %value
    of "Logical size":
      if not logicalValid(value):invalid()
      geometry["logical_size"] = %value
    of "Current mode":
      if modeWidth(value,"normal",1)==0:invalid()
      explicitMode=value
      explicitSeen=true
    else:discard
  finish()
  %*{"heads":heads}

when isMainModule:
  var response:string
  const maxSnapshotReply = 4*1024*1024
  proc output_topology_snapshot*(data:cstring;length:csize_t):cstring {.exportc,dynlib,cdecl.} =
    if data==nil or length==0 or length>csize_t(maxSnapshot):return nil
    try:
      var input=newString(int(length))
      copyMem(addr input[0],data,int(length))
      response = $snapshot(input)
      if response.len>maxSnapshotReply:return nil
      return response.cstring
    except CatchableError:return nil

  proc output_topology_abi*():cint {.exportc,dynlib,cdecl.}=2
  proc OutputTopologyNimMain() {.importc,cdecl.}
  proc output_topology_init*() {.exportc,dynlib,cdecl.}=OutputTopologyNimMain()
  proc output_topology_plan*(data:cstring;length:csize_t):cstring {.exportc,dynlib,cdecl.} =
    if data==nil or length==0 or length>csize_t(maxInput):return nil
    try:
      var input=newString(int(length))
      copyMem(addr input[0],data,int(length))
      response = $plan(input)
      return response.cstring
    except CatchableError:return nil
