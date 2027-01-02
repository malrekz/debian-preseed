## Pure, bounded PulseAudio JSON selection; only internal ALSA output
## devices are eligible. No guesses based on user-facing descriptions.
import std/[algorithm,json,strutils,os]
import bounded_json,native_session_account,whisper_state,whisper_audio,child_runner

const
  Pactl="__INSTALLER_PATH_DIR_USR__/bin/pactl"
  Limits=JsonLimits(bytes:1048576,depth:16,nodes:100000,members:4096,stringBytes:16384)
type SpeakerChoice* = object
  name*,selection*:string

proc field(node:JsonNode; key:string):JsonNode =
  if node!=nil and node.kind==JObject and node.hasKey(key):node[key]
  else:nil

proc value(node:JsonNode):string =
  if node!=nil and node.kind==JString:node.getStr() else:""

proc activeName(node:JsonNode):string =
  if node!=nil and node.kind==JObject:value(field(node,"name"))
  else:value(node)

proc safeName(name:string):bool =
  if name.len notin 1..512 or name[0]=='-':return false
  for ch in name:
    if ord(ch)<32 or ord(ch)==127:return false
  true

proc internal(name,prefix:string):bool =
  for bus in ["pci","platform","soc"]:
    if name.startsWith(prefix & bus & "-"):return true

proc speakerChoice(node:JsonNode; active:string; profile:bool):string =
  if node==nil:return
  var candidates:seq[string]
  proc accept(name:string; entry:JsonNode) =
    if entry==nil or entry.kind!=JObject or not safeName(name):return
    let lower=name.toLowerAscii()
    if "speaker" notin lower or (profile and "headphone" in lower):return
    let availability=field(entry,"availability")
    if (if availability!=nil:value(availability) else:value(field(entry,"available")))=="no":return
    candidates.add(name)
  case node.kind
  of JArray:
    for entry in node:accept(value(field(entry,"name")),entry)
  of JObject:
    for name,entry in node:accept(name,entry)
  else:discard
  if active in candidates:return active
  candidates.sort()
  if candidates.len>0:result=candidates[0]

proc speakerProfiles*(raw:string):seq[SpeakerChoice] =
  let cards=strictJson(raw,Limits)
  if cards.kind!=JArray:fail("invalid audio card JSON")
  for card in cards:
    let name=value(field(card,"name"))
    if not safeName(name) or not internal(name,"alsa_card."):continue
    let active=activeName(field(card,"active_profile"))
    let choice=speakerChoice(field(card,"profiles"),active,true)
    if choice.len>0 and choice!=active:result.add(SpeakerChoice(name:name,selection:choice))
  result.sort(proc(a,b:SpeakerChoice):int=cmp(a.name,b.name))

proc speakerSinks*(raw:string):seq[SpeakerChoice] =
  let sinks=strictJson(raw,Limits)
  if sinks.kind!=JArray:fail("invalid playback device JSON")
  for sink in sinks:
    let name=value(field(sink,"name"))
    if not safeName(name) or not name.startsWith("alsa_output."):continue
    let bus=value(field(field(sink,"properties"),"device.bus"))
    if not internal(name,"alsa_output.") and bus notin ["pci","platform","soc"]:continue
    let lower=name.toLowerAscii()
    if "hdmi" in lower or "displayport" in lower or "display.port" in lower or
        "display_port" in lower or "display-port" in lower or "display port" in lower:continue
    let choice=speakerChoice(field(sink,"ports"),activeName(field(sink,"active_port")),false)
    if choice.len>0 or "speaker" in lower:result.add(SpeakerChoice(name:name,selection:choice))
  result.sort(proc(a,b:SpeakerChoice):int=cmp(a.name,b.name))

proc pactl(account:DesktopAccount; args:seq[string]; timeout=2000):ChildResult =
  runChild(@[Pactl] & args,audioEnvironment(account),timeout,maximum=1048576)

proc change(account:DesktopAccount; args:seq[string]) =
  let response=pactl(account,args)
  if response.outcome!=childExited or response.status!=0:fail("playback control failed")

proc selectSpeakers*(account:DesktopAccount) =
  let cards=pactl(account,@["--format=json","list","cards"])
  if cards.outcome==childExited and cards.status==0:
    for card in speakerProfiles(cards.output):
      change(account,@["set-card-profile",card.name,card.selection])
  let deadline=clockMs()+10000
  var backoff=50'i64
  while clockMs()<deadline:
    let remaining=deadline-clockMs()
    if remaining<=0:break
    let sinks=pactl(account,@["--format=json","list","sinks"],int(min(2000'i64,remaining)))
    if sinks.outcome==childExited and sinks.status==0:
      let eligible=speakerSinks(sinks.output)
      if eligible.len>0:
        let sink=eligible[0]
        if sink.selection.len>0:change(account,@["set-sink-port",sink.name,sink.selection])
        change(account,@["set-default-sink",sink.name])
        stderr.writeLine("labwc audio: selected internal speakers for this login")
        return
    let delay=min(backoff,deadline-clockMs())
    if delay>0:sleep(int(delay))
    backoff=if backoff<100:100'i64 elif backoff<250:250'i64 else:500'i64
  stderr.writeLine("labwc audio: no available internal speaker; retained available output")

proc speakersSelfTest*():bool =
  let cards=speakerProfiles("""[{"name":"alsa_card.pci-x","active_profile":"Headphones","profiles":{"Speaker":{"available":"yes"},"Speaker Headphones":{"available":"yes"},"Speaker Bad":{"available":"no"}}},{"name":"alsa_card.usb-x","profiles":{"Speaker":{"available":"yes"}}}]""")
  if cards.len!=1 or cards[0].selection!="Speaker":return false
  let sinks=speakerSinks("""[{"name":"alsa_output.pci-x.Speaker"},{"name":"alsa_output.pci-x.hdmi.Speaker"},{"name":"alsa_output.usb-x.Speaker"},{"name":"alsa_output.platform-y.analog","ports":[{"name":"analog-output-speaker","availability":"yes"}]}]""")
  sinks.len==2 and sinks[0].name=="alsa_output.pci-x.Speaker" and
    sinks[1].selection=="analog-output-speaker"
