# Native BlueZ CLI adapter; retain the existing bluetoothctl authority.
import std/[json,os,posix,strutils]
from std/unicode import validateUtf8,runes
import desktop_picker_runtime
import bluetooth_contract
const
  ctl="__INSTALLER_PATH_DIR_USR__/bin/bluetoothctl"
  notifySend="__INSTALLER_PATH_DIR_USR__/bin/notify-send"
  terminal="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  runtimeBase="__INSTALLER_PATH_DIR_RUN_USER__"
  busSocket="__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
  tty="__INSTALLER_PATH_DIR_DEV__/tty"
  labels=["Open interactive console","Scan for devices…","Pair device","Connect device","Disconnect device","Manage device","Adapter settings"]
  routes=["open","scan","pair-menu","connect","disconnect","manage","adapter"]
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc check(status:int) =
  if status>=128 or dpOutcomeUnknown():quit(if status>=128:status else:125)

proc command(args:seq[string];timeout=10000;capture=false;interactive=false;input="";delayAt=0;delayMs=0):DesktopResult =
  var env:seq[string]
  for key,value in envPairs():
    if key notin ["TERM","NO_COLOR"]:env.add(key & "=" & value)
  env.add("TERM=" & (if interactive:"xterm-256color" else:"dumb"))
  env.add("NO_COLOR=1")
  result=dpRun(args,input=input,inputMode=(if input.len>0:1 elif interactive:0 else:2),
    outputMode=(if capture:1 elif delayMs>0:2 else:0),timeout=timeout,limit=(if capture:262144 else:0),
    quiet=delayMs>0,environment=env,delayAt=delayAt,delayMs=delayMs)
  check(result.status)

proc notify(urgency,icon,category,summary,body:string) =
  if posix.access(notifySend.cstring,X_OK)!=0 or getEnv("DBUS_SESSION_BUS_ADDRESS").len==0:return
  discard command(@[notifySend,"-a","Bluetooth","-u",urgency,"-i",icon,"-c",category,summary,body],2000)

proc controller():string =
  let ans=command(@[ctl,"--timeout","5"],7000,true,input="show\nquit\n")
  if ans.status==0:return ans.output

proc powered(output:string):bool =
  for line in output.splitLines():
    if line.splitWhitespace() == @["Powered:","yes"]:return true
  false

proc address(value:string):bool =
  dpRegex("\\A[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\\z",value)

proc controllerCommand(action,value:string):bool =
  command(@[ctl,"--timeout","10",action,value],12000).status==0
proc deviceCommand(action,value:string):bool =
  address(value) and command(@[ctl,"--timeout","20",action,value.toUpperAscii()],22000).status==0

proc power(state:string):int =
  if controllerCommand("power",state):
    notify("normal",normalIcon,"device.changed","Bluetooth turned " & state,"The Bluetooth controller is now powered " & state & ".")
    return 0
  notify("critical",errorIcon,"device.error","Bluetooth power change failed","The controller could not be powered " & state & ".")
  1

proc scan():int =
  if not powered(controller()) and power("on")!=0:return 1
  notify("normal",normalIcon,"device.added","Bluetooth scan started","Scanning for nearby devices for 6 seconds.")
  let ans=command(@[ctl,"--timeout","11"],13000,input="scan on\nscan off\nquit\n",delayAt=8,delayMs=6000)
  if ans.status==0:
    notify("normal",normalIcon,"device.added","Bluetooth scan completed","Nearby devices are now available in the Bluetooth action menu.")
    return 0
  discard command(@[ctl,"--timeout","5","scan","off"],7000)
  notify("critical",errorIcon,"device.error","Bluetooth scan failed","The nearby-device scan did not complete successfully.")
  1

proc connected(output:string):bool =
  for line in output.splitLines():
    let pieces=line.splitWhitespace()
    if pieces.len>=2 and pieces[0]=="Device" and address(pieces[1]):return true
  false

proc status():int =
  var glyph=unavailableGlyph
  var tooltip="Bluetooth system D-Bus is unavailable"
  var kind="unavailable"
  var m:DesktopMeta
  if dpMeta(busSocket,m) and (m[2] and 0o170000'u64)==0o140000'u64:
    let state=controller()
    tooltip="No Bluetooth controller detected"
    if "Controller " in state:
      if powered(state):
        let ans=command(@[ctl,"--timeout","5","devices","Connected"],7000,true)
        let active=ans.status==0 and connected(ans.output)
        glyph=if active:connectedGlyph else:enabledGlyph
        kind=if active:"connected" else:"enabled"
        tooltip=if active:"Bluetooth is on with a connected device" else:"Bluetooth is on"
      else:
        glyph=disabledGlyph
        kind="disabled"
        tooltip="Bluetooth is off"
      tooltip.add("\nLeft-click: Bluetooth actions\nRight-click: power toggle")
  echo $(%*{"text":glyph,"tooltip":tooltip,"class":kind})
  0

proc openConsole(label:string):int =
  if not dpExecutable(terminal):return 1
  notify("normal",normalIcon,"device.added","Bluetooth " & label & " controls opened","Use bluetoothctl in the interactive console to complete the selected action.")
  let ans=dpRun(@[terminal,"-e",ctl,"--agent","KeyboardDisplay"],inputMode=0,outputMode=0,limit=0,timeout=0)
  check(ans.status)
  ans.status

proc pair(value:string):int =
  let mac=value.toUpperAscii()
  echo "Pairing Bluetooth device ",mac,"\n"
  let paired=command(@[ctl,"--agent","KeyboardDisplay","--timeout","90","pair",mac],95000,interactive=true)
  if paired.status!=0:
    notify("critical",errorIcon,"device.error","Bluetooth pairing failed","Pairing did not complete for " & mac & ".")
    return 1
  let trusted=deviceCommand("trust",mac)
  let linked=deviceCommand("connect",mac)
  notify("normal",normalIcon,"device.added","Bluetooth device paired","Paired " & mac & ". Trust: " &
    (if trusted:"trusted" else:"failed") & ". Connection: " & (if linked:"connected" else:"failed") & ".")
  if trusted and linked:0 else:1

proc info(value:string):int =
  discard command(@[ctl,"--timeout","15","info",value.toUpperAscii()],17000,interactive=true)
  let response=dpTtyLine(tty,"\nPress Enter to close this terminal.",512)
  check(response.status)
  0

proc dispatch(args:seq[string]):int
proc menu():int =
  let ans=dpRun(@[picker,"menu","--dmenu","--prompt","Bluetooth"],input=labels.join("\n") & "\n",inputMode=1,timeout=120000,limit=16384)
  if ans.status==1:return 0
  if ans.status!=0:return ans.status
  var selected=ans.output
  if selected.endsWith("\n"):selected.setLen(selected.len-1)
  let index=labels.find(selected)
  if index<0:return 0
  dispatch(@[routes[index]])

proc dispatch(args:seq[string]):int =
  if args.len==0:return 1
  let action=args[0]
  if action in ["pair","info"]:
    if args.len!=2 or not address(args[1]):return 1
    return (if action=="pair":pair(args[1]) else:info(args[1]))
  if args.len!=1:return 1
  case action
  of "status":status()
  of "open","console":openConsole("interactive")
  of "pair-menu":openConsole("pairing")
  of "connect","disconnect","manage","adapter":openConsole(action)
  of "menu":menu()
  of "scan":scan()
  of "power-toggle":power(if powered(controller()):"off" else:"on")
  else:1

proc selfTest():int =
  if not powered("Controller xx\n\tPowered: yes\n") or powered("Powered: no\n"):return 1
  if not connected("Device AA:BB:CC:DD:EE:FF Headphones\n") or connected("Device bad label\n"):return 1
  if not address("AA:BB:CC:DD:EE:FF") or address("AA:BB:CC:DD:EE:FF\n"):return 1
  for value in [normalIcon,errorIcon,unavailableGlyph,connectedGlyph,enabledGlyph,disabledGlyph]:
    if value.len==0 or validateUtf8(value) != -1:return 1
    for ch in value.runes:
      if dpControl(ch):return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if getuid()==0 or geteuid()!=getuid() or getEnv("LABWC_SESSION_OWNER")!="desktop":return 1
  let runtime=runtimeBase / $getuid()
  if getEnv("XDG_RUNTIME_DIR")!=runtime or not dpPrivateDir(runtime):return 1
  if posix.access(ctl.cstring,X_OK)!=0:return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  dispatch(args)
try:quit(main())
except CatchableError:
  stderr.writeLine("fatal: Bluetooth control failed")
  quit(1)
