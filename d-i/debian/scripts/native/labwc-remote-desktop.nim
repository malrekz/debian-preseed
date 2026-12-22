# Native Remote Desktop navigation. The fixed, one-shot worker owns the
# existing credential-free profile schema, editor and FreeRDP launch policy.
import std/[algorithm,json,os,posix,strutils,tables]
from std/unicode import validateUtf8,runes
import desktop_picker_runtime
const
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-remote-desktop-worker"
  rows=["Connect to Target (Direct)","Connect to Target (Shared)",
    "Select Saved Connection","Save Connection (Direct)","Save Connection (Shared)",
    "Edit Saved Connection","Delete Saved Connection","Open Saved Connections Folder",
    "Show FreeRDP Help"]
  operations=["direct","shared","connect","save-direct","save-shared","edit","delete","folder","help"]
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid Remote Desktop menu data")
proc safeLabel(value:string):bool =
  if value.len==0 or value.len>4096 or validateUtf8(value) != -1:return false
  for r in value.runes:
    if dpControl(r) or int(r) in [0x2028,0x2029]:return false
  true
proc parseProfiles(data:string):OrderedTable[string,string] =
  result=initOrderedTable[string,string]()
  if data.len>262144:invalid()
  let node=parseJson(data)
  if node.kind!=JArray or node.len>128:invalid()
  for row in node:
    if row.kind!=JArray or row.len!=2 or row[0].kind!=JString or row[1].kind!=JString:invalid()
    let label=row[0].getStr()
    let token=row[1].getStr()
    if not safeLabel(label) or token.len>32768 or not dpRegex("\\A[A-Za-z0-9_-]+={0,2}\\z",token) or result.hasKey(label):invalid()
    result[label]=token
proc choose(prompt:string;options:seq[string]):string =
  if options.len==0:return ""
  if options.len>128:invalid()
  for option in options:
    if not safeLabel(option):invalid()
  let answer=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],
    input=options.join("\n") & "\n",inputMode=1,timeout=120000,limit=16384)
  if answer.status==1:return ""
  if answer.status!=0:quit(answer.status)
  result=answer.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if result notin options:return ""
proc perform(args:seq[string]):int =
  let answer=dpRun(@[worker] & args,inputMode=0,outputMode=0,limit=0,timeout=0)
  if answer.status in [3,75,125] or answer.status>=128 or dpOutcomeUnknown():
    quit(if answer.status==0:125 else:answer.status)
  answer.status
proc saved(operation:string) =
  let answer=dpRun(@[worker,"--native-profiles"],timeout=5000,limit=262144)
  if answer.status!=0:quit(answer.status)
  let profiles=parseProfiles(answer.output)
  if profiles.len==0:
    discard perform(@["--native-action","empty"])
    return
  var labels:seq[string]
  for label in profiles.keys:labels.add(label)
  labels.sort()
  let prompt=if operation=="connect":"Saved connection" elif operation=="edit":"Edit saved connection" else:"Delete saved connection"
  let label=choose(prompt,labels)
  if label.len>0:discard perform(@["--native-saved",operation,profiles[label]])
proc selfTest():int =
  let sample=parseProfiles("[[\"Test connection\",\"YWJjZA==\"]]")
  if sample.len!=1 or sample["Test connection"]!="YWJjZA==":return 1
  if safeLabel("unsafe\nlabel"):return 1
  try:
    discard parseProfiles("[[\"x\",\"bad token\"]]")
    return 1
  except CatchableError:discard
  0
proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if getuid()==0 or getuid()!=geteuid():return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  if args.len>0:
    if (args.len==1 and args[0]=="_help") or
       (args.len==2 and args[0] in ["_connect","_print-command"] and args[1].len<=32768):
      return perform(args)
    return 1
  if perform(@["--native-check"])!=0:return 1
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  while true:
    let selection=choose("Remote Desktop Management",@rows)
    if selection.len==0:return 0
    let index=rows.find(selection)
    if index<0:invalid()
    let operation=operations[index]
    if operation in ["connect","edit","delete"]:saved(operation)
    else:discard perform(@["--native-action",operation])
try:quit(main())
except CatchableError:
  stderr.writeLine("Remote Desktop menu failed")
  quit(1)
