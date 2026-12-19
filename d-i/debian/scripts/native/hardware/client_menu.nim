## Pure menu navigation and typed broker dispatch. Native process, socket and
## report owners are injected by the client; tests use inert callbacks.
import std/[json,strutils]
import selection, transaction, broker_protocol

type
  PickerEffect* = proc(entries:seq[string]; prompt:string):tuple[status:int,value:string] {.closure.}
  RequestEffect* = proc(action:Action; vendor:Vendor; profile:Profile; confirmed:bool):JsonNode {.closure.}
  NoticeEffect* = proc(message:string; error:bool) {.closure.}
  ReportEffect* = proc(value:JsonNode):tuple[jsonPath,textPath:string] {.closure.}
  MenuEffects* = object
    choose*:PickerEffect
    request*:RequestEffect
    notify*:NoticeEffect
    save*:ReportEffect

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc pickerReply*(entries:seq[string]; status:int; output:string):tuple[status:int,value:string] =
  if status==1: return (0,"")
  if status!=0: return (status,"")
  var value=output
  if value.endsWith("\n"): value.setLen(value.len-1)
  if value notin entries: return (2,"")
  (0,value)

const top* = ["Set Single Tuning Profile","Generate Hardware Tuning Report","Start Automatic Tuning",
       "Stop Automatic Tuning","Enable Autostart Tuning at Boot","Disable Autostart Tuning at Boot",
       "Reset Hardware Tuning","Show Hardware Tuning Status","Back"]

proc installed(state:JsonNode):set[Vendor] =
  if not state.hasKey("vendors") or state["vendors"].kind!=JArray: fail("invalid broker vendor set")
  for node in state["vendors"].items:
    if node.kind!=JString: fail("invalid broker vendor")
    let vendor=parseVendor(node.getStr())
    if vendor in result: fail("duplicate broker vendor")
    result.incl(vendor)
  if result=={}: fail("no installed hardware tuning vendors")

proc ownerClaimed(state:JsonNode):bool =
  state.hasKey("policy_owner") and state["policy_owner"].kind==JObject and
    state["policy_owner"].hasKey("claimed") and state["policy_owner"]["claimed"].getBool()

proc confirm(effects:MenuEffects; state:JsonNode; boot:bool):tuple[status:int,accepted:bool] =
  if not state.hasKey("power_profiles_api") or state["power_profiles_api"] != %true:
    fail("native Intel provider is not available")
  let accept=if boot: "Confirm: enable custom tuning at boot" else: "Confirm: start custom tuning"
  let selected=effects.choose(@["Cancel - leave power policy unchanged",accept],"Power policy> ")
  (selected.status,selected.value==accept)

proc hasFaults*(state:JsonNode):bool =
  not state.hasKey("faults") or state["faults"].kind!=JObject or state["faults"].len!=0

proc runMenu*(effects:MenuEffects):int =
  if effects.choose==nil or effects.request==nil or effects.notify==nil or effects.save==nil:
    fail("incomplete native menu authority")
  while true:
    let state=effects.request(Action.status,intel,noProfile,false)
    let vendors=installed(state)
    let selected=effects.choose(@top,"Hardware Tuning> ")
    if selected.status!=0: return selected.status
    if selected.value in ["","Back"]: return 0
    var value:JsonNode
    var label=selected.value
    if selected.value==top[7]:
      effects.notify(state.pretty(2),false)
      return 0
    if selected.value==top[1]:
      let data=effects.request(Action.report,intel,noProfile,false)
      let paths=effects.save(data)
      var errors:seq[string]
      if data.hasKey("hardware") and data["hardware"].kind==JObject:
        for vendor,entry in data["hardware"].pairs:
          if entry.kind!=JObject or entry.hasKey("error"): errors.add(vendor)
      effects.notify("Report saved: " & paths.textPath &
        (if errors.len>0: "; unavailable inventory: " & errors.join(", ") else: ""),errors.len>0)
      return ord(errors.len>0)
    if selected.value==top[0]:
      var entries= @["Reset Profiles [All]"]
      var choices:seq[tuple[vendor:Vendor,profile:Profile]]
      for vendor in Vendor:
        if vendor notin vendors: continue
        for profile in [performance,Profile.high,balanced,silent]:
          entries.add("Set " & profileName(profile).capitalizeAscii() & " Profile [" &
            ($vendor).capitalizeAscii() & "]")
          choices.add((vendor,profile))
      entries.add("Back")
      while true:
        let chosen=effects.choose(entries,"Single tuning profile> ")
        if chosen.status!=0: return chosen.status
        if chosen.value in ["","Back"]: break
        label=chosen.value
        if chosen.value==entries[0]:
          value=effects.request(Action.profilesReset,intel,noProfile,false)
          break
        let index=entries.find(chosen.value)-1
        if index notin 0..<choices.len: fail("invalid menu choice")
        let choice=choices[index]
        var confirmed=false
        if choice.vendor==intel and not ownerClaimed(state):
          let answer=confirm(effects,state,false)
          if answer.status!=0: return answer.status
          if not answer.accepted: continue
          confirmed=true
        value=effects.request(Action.manual,choice.vendor,choice.profile,confirmed)
        break
      if value==nil: continue
    else:
      let action=case selected.value
        of top[2]: Action.autoStart
        of top[3]: Action.autoStop
        of top[4]: Action.bootEnable
        of top[5]: Action.bootDisable
        of top[6]: Action.reset
        else: fail("invalid hardware menu action")
      var confirmed=false
      if action in {Action.autoStart,Action.bootEnable} and intel in vendors:
        let answer=confirm(effects,state,action==Action.bootEnable)
        if answer.status!=0: return answer.status
        if not answer.accepted: continue
        confirmed=true
      value=effects.request(action,intel,noProfile,confirmed)
    if hasFaults(value):
      effects.notify("Tuning requires attention: " & $value{"faults"},true)
      return 1
    effects.notify(label & "; applied=" & $value{"applied"} & "; automatic=" & $value{"automatic"} &
      "; autostart=" & $value{"autostart"},false)
    return 0

