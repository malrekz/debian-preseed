## Installer-only publication plan. The caller supplies already admitted
## template bytes and independently rendered desktop defaults. Validate
## everything before the first publication; do not contact PID 1 or drivers.
import std/[json,sets,strutils]
import selection, transaction, state_store, installer_policy

type
  Asset* = object
    destination*,content*:string
    mode*:int
  Enablement* = object
    directory*,unit*:string
  InstallPlan* = object
    assets*:seq[Asset]
    links*:seq[Enablement]
  TemplateReader* = proc(relative:string):string {.closure.}
  Member = object
    key:string
    first,valueFirst,last:int

const
  click* = "__INSTALLER_PATH_DIR_USR_BIN__/systemd-run --user --quiet --collect --service-type=exec --expand-environment=no --slice=app.slice --property=Requisite=labwc-session.target --property=After=labwc-session.target --property=PartOf=labwc-session.target --property=ExitType=cgroup --property=KillMode=control-group --property=TimeoutStopSec=20s -- __INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-hardware-tuning menu"
  profiles=[performance,Profile.high,balanced,silent]
  applications=[
    ("labwc-native-.service","high","__INSTALLER_PATH_DIR_SYSTEMD_USER_LABWC_NATIVE_FAMILY_DROPIN__"),
    ("labwc-wayland-.service","balanced","__INSTALLER_PATH_DIR_SYSTEMD_USER_LABWC_WAYLAND_FAMILY_DROPIN__"),
    ("labwc-electron-.service","high","__INSTALLER_PATH_DIR_SYSTEMD_USER_LABWC_ELECTRON_FAMILY_DROPIN__"),
    ("labwc-devops-.service","performance","__INSTALLER_PATH_DIR_SYSTEMD_USER_LABWC_DEVOPS_FAMILY_DROPIN__"),
    ("llama-server.service","performance","__INSTALLER_PATH_DIR_SYSTEMD_USER_LLAMA_SERVER_DROPIN__")]
  whitespace={' ','\t','\r','\n'}

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc ws(raw:string; at:var int) =
  while at<raw.len and raw[at] in whitespace: inc at

proc quoted(raw:string; at:var int):string =
  let start=at
  if at>=raw.len or raw[at]!='"': fail("expected Waybar JSON string")
  inc at
  while at<raw.len:
    let ch=raw[at]
    inc at
    if ch=='"': return parseJson(raw[start..<at]).getStr()
    if ch=='\\': inc at
  fail("unterminated Waybar JSON string")

proc skipValue(raw:string; at:var int) =
  raw.ws(at)
  if at>=raw.len: fail("missing Waybar JSON value")
  if raw[at]=='"':
    discard raw.quoted(at)
  elif raw[at] in {'{','['}:
    var stack:seq[char]
    while at<raw.len:
      let ch=raw[at]
      case ch
      of '"': discard raw.quoted(at);continue
      of '{': stack.add('}')
      of '[': stack.add(']')
      of '}',']':
        if stack.len==0 or stack.pop()!=ch: fail("invalid Waybar delimiter")
        if stack.len==0:
          inc at
          return
      else: discard
      inc at
    fail("unterminated Waybar JSON object")
  else:
    let start=at
    while at<raw.len and raw[at] notin {',','}',']',' ','\t','\r','\n'}: inc at
    if at==start: fail("missing Waybar scalar")

proc members(raw:string; opening:int):tuple[items:seq[Member],closing:int] =
  if opening<0 or opening>=raw.len or raw[opening]!='{': fail("expected Waybar object")
  var at=opening+1
  raw.ws(at)
  while at<raw.len and raw[at]!='}':
    if result.items.len>=4096: fail("Waybar object member limit")
    let first=at
    let key=raw.quoted(at)
    raw.ws(at)
    if at>=raw.len or raw[at]!=':': fail("invalid Waybar member separator")
    inc at
    raw.ws(at)
    let valueFirst=at
    raw.skipValue(at)
    result.items.add(Member(key:key,first:first,valueFirst:valueFirst,last:at))
    raw.ws(at)
    if at>=raw.len: fail("unterminated Waybar object")
    if raw[at]=='}': break
    if raw[at]!=',': fail("invalid Waybar member delimiter")
    inc at
    raw.ws(at)
  if at>=raw.len or raw[at]!='}': fail("unterminated Waybar object")
  result.closing=at

proc battery(raw:string):tuple[items:seq[Member],closing:int] =
  if raw.len>2*1024*1024: fail("Waybar battery source exceeds limit")
  let data=strictJson(raw)
  if data.kind!=JObject or not data.hasKey("custom/battery") or data["custom/battery"].kind!=JObject:
    fail("missing native custom/battery object")
  var first=0
  raw.ws(first)
  let root=raw.members(first)
  for member in root.items:
    if member.key=="custom/battery":
      return raw.members(member.valueFirst)
  fail("missing battery object span")

proc patchBattery*(raw:string):string =
  result=raw
  let b=battery(result)
  var release= -1
  for i,member in b.items:
    if member.key=="on-click-right":
      fail("fresh native battery menu must not contain a press action")
    if member.key=="on-click-right-release":
      if parseJson(result[member.valueFirst..<member.last]) != %click:
        fail("foreign battery action conflicts with hardware menu")
      release=i
  if release<0:
    if b.items.len==0: fail("empty battery object")
    let m=b.items[^1]
    let lineStart=result.rfind('\n',0,m.first)+1
    let indent=result[lineStart..<m.first]
    let closeStart=result.rfind('\n',0,b.closing)+1
    if closeStart>m.last and indent.len>0 and indent.strip().len==0:
      result=result[0..<m.last] & "," & result[m.last..<closeStart] &
        indent & "\"on-click-right-release\": " & $(%click) & "\n" & result[closeStart..^1]
    else:
      result=result[0..<m.last] & ", \"on-click-right-release\": " & $(%click) & result[m.last..^1]
  let verified=strictJson(result)["custom/battery"]
  if verified.hasKey("on-click-right") or not verified.hasKey("on-click-right-release") or
      verified["on-click-right-release"] != %click:
    fail("battery action publication failed verification")

proc render*(raw:string; values:JsonNode):string =
  if raw.len>256*1024 or '\0' in raw: fail("invalid hardware template size")
  var at=0
  while at<raw.len:
    let first=raw.find(("__INSTALLER" & "_"),at)
    if first<0:
      result.add(raw[at..^1])
      break
    result.add(raw[at..<first])
    let start=first+12
    let stop=raw.find("__",start)
    if stop<0: fail("unterminated hardware placeholder")
    let key=raw[start..<stop]
    if values.kind!=JObject or not values.hasKey(key) or values[key].kind!=JString:
      fail("unexpected hardware template placeholder: " & key)
    result.add(values[key].getStr())
    at=stop+2
    if result.len>2*1024*1024: fail("hardware template output exceeds limit")
  if ("__INSTALLER" & "_") in result: fail("unresolved hardware template")

proc makeInstallPlan*(policy:InstallPolicy; uid,gid:uint32; readTemplate:TemplateReader;
    desktopDefaults,skelBattery,accountBattery:string):InstallPlan =
  if readTemplate==nil or gid>=2147483648'u32: fail("invalid hardware installation authority")
  let config=brokerConfig(policy.broker)
  let vendors=config.selection.installed
  let values=templateValues(policy,uid,gid)
  var plan:InstallPlan
  var destinations=initHashSet[string]()
  proc put(destination,data:string; mode=0o644) =
    if destination.len notin 2..4096 or destination[0]!='/' or
        ".." in destination or "//" in destination or destination in destinations:
      fail("invalid or duplicate hardware publication destination")
    destinations.incl(destination)
    plan.assets.add(Asset(destination:destination,content:data,mode:mode))
  proc asset(relative:string; substitutions:JsonNode; mode=0o644; destination="") =
    let path=if destination.len==0: "/" & relative else: destination
    put(path,render(readTemplate(relative),substitutions),mode)
  let empty=newJObject()
  for vendor in Vendor:
    if vendor in vendors:
      let leaf="etc/hardware-tuning/" & $vendor & ".json"
      put("/" & leaf,policy.vendors[vendor].pretty(2) & "\n",0o600)
  asset("etc/systemd/system/hardware-tuning.socket",values)
  if nvidia in vendors:
    for leaf in ["etc/systemd/system/nvidia-tuning-policy.service",
        "etc/systemd/system/hardware-tuning.service.d/30-nvidia-policy.conf",
        "etc/udev/rules.d/72-nvidia-tuning-policy.rules"]:
      asset(leaf,empty)
  asset("etc/systemd/system/hardware-tuning.service",values)
  for unit in ["hardware-tuning-autostart.service","hardware-tuning-sleep.service"]:
    asset("etc/systemd/system/" & unit,empty)
  if config.powerProfilesApi:
    asset("etc/systemd/system/power-profiles-daemon.service.d/50-hardware-tuning.conf",values,
      destination="__INSTALLER_PATH_DIR_SYSTEMD_SYSTEM_POWER_PROFILES_DAEMON_DROPIN__/50-hardware-tuning.conf")
    asset("etc/dbus-1/system.d/90-hardware-tuning-power-profiles.conf",values)
  if config.desktop:
    for vendor in Vendor:
      if vendor notin vendors: continue
      for profile in profiles:
        asset("etc/systemd/user/" & $vendor & "-" & $profile & ".target",empty)
        asset("etc/systemd/user/hardware-tuning-" & $vendor & "-" & $profile & ".service",empty)
    for (application,profile,destination) in applications:
      var targets:seq[string]
      for vendor in Vendor:
        if vendor in vendors: targets.add($vendor & "-" & profile & ".target")
      asset("etc/systemd/user/" & application & ".d/85-hardware-tuning.conf",
        %*{"HARDWARE_TARGETS":targets.join(" ")},destination=destination & "/85-hardware-tuning.conf")
    put("__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP__/.config/waybar/modules/battery",patchBattery(skelBattery))
    if desktopDefaults.len==0: fail("missing independent desktop defaults")
    put(desktopDefaults & "/.config/waybar/modules/battery",patchBattery(accountBattery))
  # Provider selection follows all of its configuration and unit files.
  put("/etc/hardware-tuning/broker.json",policy.broker.pretty(2) & "\n",0o600)
  plan.links.add(Enablement(directory:"sockets.target.wants",unit:"hardware-tuning.socket"))
  plan.links.add(Enablement(directory:"sleep.target.requires",unit:"hardware-tuning-sleep.service"))
  if policy.autostart:
    plan.links.add(Enablement(directory:"multi-user.target.wants",unit:"hardware-tuning-autostart.service"))
  plan
