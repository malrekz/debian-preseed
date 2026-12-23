# Native unprivileged firewall menu. The shared canonical policy grammar
# and privileged action remain independent authorities, never menu code.
import std/[os,posix,strutils]
from std/unicode import validateUtf8,runes
import desktop_picker_runtime, native_firewall_policy
const
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-firewall-action"
  back="← Back"
  confirm="Apply validated firewall change"
  token="confirmed-firewall-action"
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid firewall menu response")
proc safe(value:string;limit=512):bool =
  if value.len==0 or value.len>limit or validateUtf8(value) != -1:return false
  for r in value.runes:
    if dpControl(r) or int(r) in [0x2028,0x2029]:return false
  true

proc select(prompt:string;rows:seq[string];entry=false):string =
  for row in rows:
    if not safe(row,4096):invalid()
  let ans=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],
    input=rows.join("\n") & "\n",inputMode=1,timeout=120000,limit=16384)
  if ans.status==1:return ""
  if ans.status!=0:quit(ans.status)
  result=ans.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if entry:
    if result.len>0 and not safe(result):invalid()
  elif result notin rows:return ""

proc confirmed(prompt:string):bool =
  select(prompt,@["Cancel",confirm])==confirm

proc action(args:seq[string]) =
  let ans=dpRun(@[worker] & args,inputMode=0,outputMode=0,limit=0,timeout=0)
  if ans.status in [3,75,125] or ans.status>=128:quit(ans.status)
  if ans.status!=0:stderr.writeLine("warning: firewall action returned status ",ans.status)

proc normalized(args:seq[string]):seq[string] =
  try: result = fields(normalizeRule(args))
  except ValueError: result = @[]

proc addRule(direction,verdict,scope:string) =
  let protocol=select("Protocol",@["TCP","UDP","Cancel"])
  if protocol notin ["TCP","UDP"]:return
  let port=select("Port number (1-65535)",@[],true)
  if port.len==0:return
  var cidr="-"
  if scope=="ip":
    cidr=select("IPv4 or IPv6 address/CIDR",@[],true)
    if cidr.len==0:return
  let fields=normalized(@[direction,verdict,protocol.toLowerAscii(),port,scope,cidr])
  if fields.len==0:
    stderr.writeLine("warning: invalid firewall rule fields")
    return
  var summary=fields[1] & " " & fields[0] & " " & fields[2] & "/" & fields[3] & " scope=" & fields[4]
  if fields[5]!="-":summary.add(" cidr=" & fields[5])
  if confirmed(summary):action(@["add-rule"] & fields & @[token])

proc traffic(direction:string) =
  let title=direction.capitalizeAscii()
  let prep=if direction=="incoming":" from " else:" to "
  let anyLabel=if direction=="incoming":"Any Source" else:"Any Destination"
  var labels:seq[string]
  for verdict in ["allow","block"]:
    for scope in [anyLabel,"LAN","IP/CIDR"]:
      labels.add(verdict.capitalizeAscii() & " " & title & " Port" & prep & scope)
  while true:
    let choice=select("Firewall — " & title & " Traffic",labels & @[back])
    if choice in ["",back]:return
    let i=labels.find(choice)
    if i>=0:addRule(direction,["allow","block"][i div 3],["any","lan","ip"][i mod 3])


proc managed() =
  while true:
    case select("Firewall — Status & Managed Rules",@["Show Firewall Status","Remove Managed Firewall Rule","Reset Managed Firewall Rules",back])
    of "",back:return
    of "Show Firewall Status":action(@["status"])
    of "Remove Managed Firewall Rule":
      let current=loadManagedRules()
      var labels:seq[string]
      for rule in current:labels.add(ruleLabel(rule))
      if labels.len==0:continue
      let choice=select("Remove managed firewall rule",labels)
      if choice.len==0:continue
      for rule in current:
        if ruleLabel(rule)==choice and confirmed("Remove " & rule.id):
          action(@["remove-rule",rule.id,token])
          break
    of "Reset Managed Firewall Rules":
      if confirmed("Remove every managed firewall rule"):action(@["reset-rules",token])
    else:invalid()

proc selfTest():int =
  result = 1
  if policySelfTest(): result = 0

proc main():int =
  if commandLineParams() == @["--installer-self-test"]:return selfTest()
  if paramCount()!=0 or getuid()==0 or geteuid()!=getuid():return 1
  for path in [picker,worker]:
    if not dpExecutable(path):return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  while true:
    case select("Endpoint Security — Firewall Security",@["⮞ Status & Managed Rules","⮞ Incoming Traffic","⮞ Outgoing Traffic",back])
    of "",back:return 0
    of "⮞ Status & Managed Rules":managed()
    of "⮞ Incoming Traffic":traffic("incoming")
    of "⮞ Outgoing Traffic":traffic("outgoing")
    else:invalid()
try:quit(main())
except CatchableError:
  stderr.writeLine("fatal: firewall menu failed")
  quit(1)
