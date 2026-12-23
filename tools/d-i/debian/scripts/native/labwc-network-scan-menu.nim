# Native unprivileged scanning navigation. The existing action owns all
# execution, capability and target-scope validation; no scanner is launched here.
import std/[algorithm,json,os,posix,strutils,tables]
from std/unicode import validateUtf8,runes
import desktop_picker_runtime
import network_scan_contract
const
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-network-scan-action"
  ip="__INSTALLER_PATH_DIR_USR__/bin/ip"
  dumpcap="__INSTALLER_PATH_DIR_USR__/bin/dumpcap"
  back="← Back"
  wanApproval="I am authorized to scan this WAN host"
  kinds=["none","localhost","private-network","private-host","wan","scope-network","scope-host","interface","file"]
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid scanning menu response")
proc safe(value:string;limit=4096):bool =
  if value.len==0 or value.len>limit or validateUtf8(value) != -1:return false
  for r in value.runes:
    if dpControl(r) or int(r) in [0x2028,0x2029]:return false
  true

proc select(prompt:string;rows:seq[string];entry=false):string =
  for row in rows:
    if not safe(row):invalid()
  let ans=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],
    input=rows.join("\n") & "\n",inputMode=1,timeout=120000,limit=16384)
  if ans.status==1:return ""
  if ans.status!=0:quit(ans.status)
  result=ans.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if entry:
    if result.len>0 and not safe(result,128):invalid()
  elif result notin rows:return ""

proc query(args:seq[string]):string =
  let ans=dpRun(args,timeout=5000,limit=262144)
  if ans.status==125 or ans.status>=128:quit(ans.status)
  if ans.status==0:return ans.output

proc ipRows(args:seq[string]):seq[JsonNode] =
  let data=query(@[ip,"-j"] & args)
  if data.len==0:return
  try:
    let j=parseJson(data)
    if j.kind==JArray:
      for row in j:
        if row.kind==JObject:result.add(row)
  except JsonParsingError:discard

proc field(row:JsonNode;key:string):string =
  if row.kind==JObject and row.hasKey(key) and row[key].kind==JString:return row[key].getStr()

proc unique(rows:var seq[string];value:string) =
  if value.len>0 and value notin rows and rows.len<256:rows.add(value)

proc interfaceName(value:string):bool =
  dpRegex("\\A[A-Za-z0-9_.:-]{1,64}\\z",value)

proc chooseInterface():string =
  var names= @["any"]
  for line in query(@[dumpcap,"-D"]).splitLines():
    let parts=line.splitWhitespace()
    if parts.len>=2 and dpRegex("\\A[0-9]+\\.\\z",parts[0]) and interfaceName(parts[1]):
      names.unique(parts[1])
  for row in ipRows(@["link","show"]):
    let name=field(row,"ifname")
    if interfaceName(name):names.unique(name)
  select("Capture interface",names)

proc ipv4(value:string):bool =
  let parts=value.split('.')
  if parts.len!=4:return false
  for part in parts:
    if part.len notin 1..3 or (part.len>1 and part[0]=='0'):return false
    for ch in part:
      if ch notin {'0'..'9'}:return false
    if parseInt(part)>255:return false
  true

proc privateTarget(value:string;host:bool):bool =
  let parts=value.split('/')
  if parts.len notin 1..2 or not ipv4(parts[0]) or (host and parts.len!=1):return false
  var prefix=32
  if parts.len==2:
    if not dpRegex("\\A[0-9]{1,2}\\z",parts[1]):return false
    prefix=parseInt(parts[1])
  if prefix notin 24..32:return false
  let octets=parts[0].split('.')
  let a=parseInt(octets[0]);let b=parseInt(octets[1])
  a==10 or (a==172 and b in 16..31) or (a==192 and b==168) or (a==127 and prefix==32)

proc choosePrivate(host:bool):string =
  var suggestions= @["127.0.0.1"]
  if host:
    for row in ipRows(@["-4","address","show","scope","global"]):
      if row.hasKey("addr_info") and row["addr_info"].kind==JArray:
        for entry in row["addr_info"]:
          let value=field(entry,"local")
          if privateTarget(value,true):suggestions.unique(value)
    for row in ipRows(@["-4","route","show","default"]):
      let value=field(row,"gateway")
      if privateTarget(value,true):suggestions.unique(value)
  else:
    for row in ipRows(@["-4","route","show","scope","link"]):
      let value=field(row,"dst")
      if privateTarget(value,false):suggestions.unique(value)
    suggestions.unique("192.168.50.0/24")
  suggestions.unique("192.168.50.1")
  let prompt=if host:"Private or loopback IPv4 host" else:"Private IPv4 or /24-/32 CIDR"
  let value=select(prompt,suggestions,true)
  if value.len==0:return ""
  if not privateTarget(value,host):
    stderr.writeLine("warning: invalid private or loopback IPv4 target")
    return ""
  value

proc captureRows(home:string):seq[string] =
  if home.len==0 or not home.isAbsolute():return
  let root=home/"Captures"/"network-scanning"
  var m:DesktopMeta
  for dir in [home,home/"Captures",root]:
    if not dpMeta(dir,m):return
    if (m[2] and 0o170000'u64)!=0o40000'u64 or m[3]!=uint64(getuid()):invalid()
  let deadline=dpNow()+3000000000'i64
  var scanned=0
  var found:seq[(uint64,string)]
  for entry in walkDir(root):
    let path = entry.path
    if scanned>=8000 or dpNow()>=deadline or dpCancel()!=0:break
    inc scanned
    if splitFile(path).ext notin [".pcap",".pcapng"] or not safe(path):continue
    if dpMeta(path,m) and (m[2] and 0o170000'u64)==0o100000'u64 and m[3]==uint64(getuid()):
      found.add((m[7],path))
  found.sort(SortOrder.Descending)
  for i in 0..<min(50,found.len):result.add(found[i][1])

proc action(args:seq[string]) =
  let ans=dpRun(@[worker] & args,inputMode=0,outputMode=0,limit=0,timeout=0)
  if ans.status in [3,75,125] or ans.status>=128:quit(ans.status)
  if ans.status!=0:stderr.writeLine("warning: network scanning action returned status ",ans.status)

proc wan(name:string) =
  if select("WAN scan authorization",@["Cancel",wanApproval])!=wanApproval:return
  let target=select("Authorized public IPv4 address",@[],true)
  if target.len==0:return
  if not ipv4(target):
    stderr.writeLine("warning: invalid IPv4 host")
    return
  action(@[name,target,"authorized-wan-scan"])

proc dispatch(name,kind:string) =
  case kind
  of "none":action(@[name])
  of "localhost":action(@[name,"127.0.0.1","private-scan"])
  of "private-network","private-host":
    let target=choosePrivate(kind=="private-host")
    if target.len>0:action(@[name,target,"private-scan"])
  of "wan":wan(name)
  of "scope-network","scope-host":
    case select("Nmap target scope",@["Private or loopback target","Authorized WAN IPv4 host"])
    of "Authorized WAN IPv4 host":wan(name)
    of "Private or loopback target":
      let target=choosePrivate(kind=="scope-host")
      if target.len>0:action(@[name,target,"private-scan"])
    else:discard
  of "interface":
    let nameOfInterface=chooseInterface()
    if nameOfInterface.len>0:action(@[name,nameOfInterface])
  of "file":
    let rows=captureRows(dpHome())
    if rows.len>0:
      let path=select("Capture file",rows)
      if path.len>0:action(@[name,path])
  else:invalid()

proc selfTest(catalog:JsonNode):int =
  if catalog.kind!=JObject or catalog.len!=5:return 1
  for entries in catalog.fields.values:
    if entries.kind!=JObject or entries.len==0:return 1
    for label,route in entries:
      if not safe(label) or route.kind!=JArray or route.len!=2:return 1
      if route[0].kind!=JString or route[1].kind!=JString or route[1].getStr() notin kinds:return 1
  for value in ["127.0.0.1","10.0.0.1/24","172.16.0.1","192.168.1.0/24"]:
    if not privateTarget(value,false):return 1
  for value in ["127.0.0.0/24","10.0.0.0/8","172.15.0.1","192.168.01.1","8.8.8.8","192.168.1.1/33","::1"]:
    if privateTarget(value,false):return 1
  if privateTarget("10.0.0.1/32",true):return 1
  0

proc main():int =
  let catalog=parseJson(scanCatalog)
  if commandLineParams() == @["--installer-self-test"]:return selfTest(catalog)
  if paramCount()!=0 or getuid()==0 or geteuid()!=getuid():return 1
  if not dpExecutable(picker) or not dpExecutable(worker):return 1
  for path in [ip,dumpcap]:
    if posix.access(path.cstring,X_OK)!=0:return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  var categories:seq[string]
  for name in catalog.keys:categories.add("⮞ " & name)
  while true:
    let choice=select("Network Scanning",categories)
    if choice.len==0:return 0
    let category=choice["⮞ ".len..^1]
    let entries=catalog[category]
    var labels:seq[string]
    for label in entries.keys:labels.add(label)
    labels.add(back)
    while true:
      let selected=select(category,labels)
      if selected in ["",back]:break
      let route=entries[selected]
      dispatch(route[0].getStr(),route[1].getStr())
try:quit(main())
except CatchableError:
  stderr.writeLine("fatal: network scanning menu failed")
  quit(1)
