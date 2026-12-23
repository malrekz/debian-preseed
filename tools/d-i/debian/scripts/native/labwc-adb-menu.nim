# Native ADB frontend. The retained Perl backend owns all transport,
# device identity, path, permission and mutation validation.
import std/[os,posix,strutils]
from std/unicode import validateUtf8,runes,toUTF8
import desktop_picker_runtime
const
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-adb-action"
  commandPath="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin"
  back="← Back"
  confirmation="Continue with authorized ADB action"
  token="confirmed-adb-action"
  categories=["⮞ ADB Server","⮞ Devices & Shell","⮞ Files & Applications","⮞ Diagnostics & Capture","⮞ Wireless Debugging","⮞ Port Forwarding","⮞ Reboot & Recovery","⮞ Fastboot"]
  modes=["server","devices","files","diagnostics","wireless","forwarding","recovery","fastboot"]
  overrides=["LABWC_FUZZEL_MENU_WIDTH_OVERRIDE","LABWC_FUZZEL_MENU_LINES_OVERRIDE","LABWC_FUZZEL_MENU_FONT_SIZE_OVERRIDE"]
{.emit: """
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static void log_packet(const char *kind, const char *event, const char *fields) {
    const char *path = "__INSTALLER_LOG_APPS_SOCKET__";
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof addr.sun_path) return;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    time_t now = time(NULL);
    struct tm tm;
    if (!localtime_r(&now, &tm) || tm.tm_mon < 0 || tm.tm_mon > 11) return;
    static const char *months[] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    char packet[1800];
    int n = snprintf(packet, sizeof packet, "<%d>%s %2d %02d:%02d:%02d labwc-fuzzel-%s[%ld]: event=%s %s",
                     strstr(event, "failed") ? 11 : 14, months[tm.tm_mon], tm.tm_mday, tm.tm_hour,
                     tm.tm_min, tm.tm_sec, kind, (long)getpid(), event, fields);
    if (n <= 0 || n >= (int)sizeof packet) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    (void)sendto(fd, packet, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL,
                 (struct sockaddr *)&addr, sizeof addr);
    close(fd);
}
""".}
proc logPacket(kind,event,fields:cstring) {.importc:"log_packet",nodecl.}
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid ADB menu response")
proc logEvent(event,detail:string) =
  # Never include custom entry, pairing code, endpoint, path or serial.
  logPacket("action",event.cstring,("source=android-debug-bridge " & detail).cstring)

proc pickerEnv(retry=false):seq[string] =
  for key,value in envPairs():
    if retry and key in overrides:continue
    result.add(key & "=" & value)
proc choose(prompt:string;rows:seq[string];entry=false;suggestion=""):string =
  let input=if entry:suggestion & "\n" else:rows.join("\n") & "\n"
  let args= @[picker,"menu","--dmenu","--prompt",prompt]
  var ans=dpRun(args,input=input,inputMode=1,timeout=120000,limit=65536,quiet=true)
  if ans.status==2:
    var hasOverrides=false
    for name in overrides:
      if getEnv(name).len>0:hasOverrides=true
    if hasOverrides:
      logEvent("launcher-failed","status=2")
      stderr.writeLine("warning: retrying ADB menu without category sizing overrides")
      ans=dpRun(args,input=input,inputMode=1,timeout=120000,limit=65536,quiet=true,environment=pickerEnv(true))
  if ans.status==1:return ""
  if ans.status!=0:quit(ans.status)
  result=ans.output
  while result.endsWith("\n"):result.setLen(result.len-1)
  if validateUtf8(result) != -1 or '\0' in result:invalid()
  if not entry and result notin rows:result=""

proc text(prompt:string;suggestion=""):string =
  choose(prompt,@[],true,suggestion)
proc confirm(prompt:string):bool =
  choose(prompt,@["Cancel",confirmation])==confirmation
proc serial(value:string):bool =
  dpRegex("\\A[A-Za-z0-9._:-]{1,128}\\z",value)

proc action(args:seq[string];input="") =
  if args.len==0:invalid()
  let ans=dpRun(@[worker] & args,input=input,inputMode=(if input.len==0:0 else:1),outputMode=0,limit=0,timeout=86400000)
  logEvent("completed","action=" & args[0] & " status=" & $ans.status)
  if ans.status==125 or ans.status>=128 or dpOutcomeUnknown():quit(ans.status)
  if ans.status!=0:stderr.writeLine("warning: Android Debug Bridge action returned status ",ans.status,": ",args[0])

proc deviceRows(raw:string;fastboot:bool):seq[string] =
  if raw.len>65536 or validateUtf8(raw) != -1:invalid()
  for line in raw.splitLines():
    if line.strip().len==0 or line.startsWith("List of devices attached"):continue
    var clean=""
    var count=0
    for r in line.runes:
      if count>=512:break
      if dpControl(r) or int(r) in [0x2028,0x2029]:clean.add(' ')
      else:clean.add(r.toUTF8())
      inc count
    clean=clean.strip()
    let fields=clean.splitWhitespace()
    if fields.len==0 or not serial(fields[0]):invalid()
    if fastboot and "[fastboot]" notin clean:clean.add(" [fastboot]")
    result.add(clean)
    if result.len>=256:break

proc devices(fastboot:bool):DesktopResult =
  let cmd=if fastboot:"--menu-fastboot-devices" else:"--menu-devices"
  result=dpRun(@[worker,cmd],timeout=30000,limit=65536,quiet=true)
  if result.status==125 or result.status>=128 or dpOutcomeUnknown():quit(result.status)

proc selectDevice(fastboot=false):string =
  var data=devices(fastboot)
  if data.status!=0:
    action(@[if fastboot:"fastboot-list" else:"server-status"])
    return ""
  var rows=deviceRows(data.output,fastboot)
  if rows.len==0:
    if fastboot:
      action(@["fastboot-list"])
      return ""
    action(@["wait-any-device"])
    data=devices(false)
    if data.status!=0:
      action(@["server-status"])
      return ""
    rows=deviceRows(data.output,false)
    if rows.len==0:
      action(@["diagnose-devices"])
      return ""
  let row=choose(if fastboot:"Fastboot device" else:"Android device",rows)
  if row.len>0:return row.splitWhitespace()[0]

proc localFile(prompt:string):string =
  text(prompt,getEnv("HOME").strip(trailing=true,leading=false,chars={'/'}) & "/Downloads/")
proc packageName():string = text("Android package name","com.example.app")

proc fixedMenu(prompt:string;rows,commands:seq[string];id="") =
  if rows.len!=commands.len:invalid()
  while true:
    let row=choose(prompt,rows & @[back])
    if row in ["",back]:return
    let index=rows.find(row)
    if index<0:invalid()
    var args= @[commands[index]]
    if id.len>0 and commands[index]!="diagnose-devices":args.add(id)
    action(args)

proc server() =
  fixedMenu("ADB Server",
    @["Show Server Status","Start ADB Server","Repair / Restart ADB Server","Stop ADB Server","Reconnect USB Devices","Reconnect Offline Devices","Wait for Any Device (60s)","List Devices with Details","Diagnose Device Connections","Show ADB Version","Show Host Features"],
    @["server-status","start-server","repair-server","stop-server","reconnect-usb","reconnect-offline","wait-any-device","list-devices","diagnose-devices","adb-version","host-features"])

proc deviceMenu(id:string) =
  fixedMenu("ADB Device: " & id,
    @["Show Device Summary","Open Interactive Shell","List User Applications","Show Current Activity","Show Battery Status","Show Storage Status","Show CPU and Memory","List Android Users","Mirror and Control Screen (scrcpy / Wayland)"],
    @["device-summary","interactive-shell","list-packages","current-activity","battery-status","storage-status","cpu-memory","list-android-users","mirror-screen"],id)

proc diagnostics(id:string) =
  fixedMenu("ADB Diagnostics: " & id,
    @["Diagnose All Connections","Save Screenshot","Record Screen (30s)","Show Recent Logcat","Follow Live Logcat","Collect Bugreport"],
    @["diagnose-devices","screenshot","screenrecord","logcat-recent","logcat-live","bugreport"],id)

proc files(id:string) =
  while true:
    case choose("ADB Files & Apps: " & id,@["Install APK","Install / Replace APK","Uninstall Application","Clear Application Data","Grant Runtime Permission","Push File to Download","Pull Device File or Folder",back])
    of "",back:return
    of "Install APK":
      let path=localFile("APK file")
      if path.len>0:action(@["install-apk",id,path])
    of "Install / Replace APK":
      let path=localFile("Replacement APK file")
      if path.len>0:action(@["install-apk-replace",id,path])
    of "Uninstall Application":
      let pkg=packageName()
      if pkg.len>0 and confirm("Uninstall " & pkg):action(@["uninstall-package",id,pkg,token])
    of "Clear Application Data":
      let pkg=packageName()
      if pkg.len>0 and confirm("Clear all data for " & pkg):action(@["clear-app-data",id,pkg,token])
    of "Grant Runtime Permission":
      let pkg=packageName()
      let perm=text("Android permission","android.permission.POST_NOTIFICATIONS")
      if pkg.len>0 and perm.len>0 and confirm("Grant " & perm & " to " & pkg):
        action(@["grant-permission",id,pkg,perm,token])
    of "Push File to Download":
      let path=localFile("Local file to push")
      if path.len>0:action(@["push-download",id,path])
    of "Pull Device File or Folder":
      let path=text("Absolute Android path","/sdcard/Download")
      if path.len>0:action(@["pull-path",id,path])
    else:invalid()

proc wireless() =
  while true:
    case choose("ADB Wireless Debugging",@["Pair with Pairing Code","Connect to Wireless Device","Disconnect Wireless Device","Disconnect All Wireless Devices","Show mDNS Services","Enable Legacy TCP/IP Port 5555",back])
    of "",back:return
    of "Pair with Pairing Code":
      let endpoint=text("Pairing host:port","192.168.1.100:37099")
      if endpoint.len==0:continue
      let code=text("Six-digit pairing code")
      if code.len>0:action(@["pair-wireless",endpoint],code & "\n")
    of "Connect to Wireless Device":
      let endpoint=text("ADB host:port","192.168.1.100:5555")
      if endpoint.len>0:action(@["connect-wireless",endpoint])
    of "Disconnect Wireless Device":
      let endpoint=text("ADB host:port","192.168.1.100:5555")
      if endpoint.len>0:action(@["disconnect-wireless",endpoint])
    of "Disconnect All Wireless Devices":action(@["disconnect-all"])
    of "Show mDNS Services":action(@["mdns-services"])
    of "Enable Legacy TCP/IP Port 5555":
      let id=selectDevice()
      if id.len>0 and text("Enable unencrypted TCP/IP debugging on " & id & "; type the exact risk acknowledgement: type I UNDERSTAND UNENCRYPTED TCPIP 5555")=="I UNDERSTAND UNENCRYPTED TCPIP 5555":
        action(@["enable-tcpip-5555",id,"confirmed-unencrypted-tcpip-5555"])
    else:invalid()

proc forwarding(id:string) =
  while true:
    case choose("ADB Port Forwarding: " & id,@["List Forward and Reverse Rules","Forward Host TCP to Device TCP","Reverse Device TCP to Host TCP",back])
    of "",back:return
    of "List Forward and Reverse Rules":action(@["list-forwards",id])
    of "Forward Host TCP to Device TCP":
      let host=text("Host TCP port","8080")
      let device=text("Device TCP port","8080")
      if host.len>0 and device.len>0:action(@["forward-tcp",id,host,device])
    of "Reverse Device TCP to Host TCP":
      let device=text("Device TCP port","8080")
      let host=text("Host TCP port","8080")
      if host.len>0 and device.len>0:action(@["reverse-tcp",id,device,host])
    else:invalid()

proc recovery(id:string) =
  const rows=["Reboot Android","Reboot to Recovery","Reboot to Bootloader","Reboot to Sideload","Backup Device"]
  const commands=["reboot-system","reboot-recovery","reboot-bootloader","reboot-sideload","backup-device"]
  while true:
    let chosen=choose("ADB Reboot: " & id,@rows & @["Download Official Samsung Firmware","Samsung firmware flashing is unavailable (manual-only)",back])
    if chosen in ["",back]:return
    let index=rows.find(chosen)
    if index>=0:
      if confirm(chosen & ": " & id):action(@[commands[index],id,token])
    elif chosen=="Download Official Samsung Firmware":
      let model=text("Samsung model","SM-S931U1").toUpperAscii()
      let region=text("Samsung region CSC","XAA").toUpperAscii()
      if model.len>0 and region.len>0 and confirm("Download latest official firmware for " & model & "/" & region):
        action(@["samsung-download-firmware",id,model,region,"confirmed-samsung-download"])
    else:
      stderr.writeLine("Samsung flashing is unavailable because the selected device cannot be bound safely across Download Mode. Use the vendor manual procedure.")

proc fastboot() =
  while true:
    let chosen=choose("Fastboot",@["List Fastboot Devices","Show Fastboot Device Information","Reboot Fastboot Device","Reboot Fastboot Device to Bootloader",back])
    if chosen in ["",back]:return
    if chosen=="List Fastboot Devices":
      action(@["fastboot-list"])
      continue
    let id=selectDevice(true)
    if id.len==0:continue
    case chosen
    of "Show Fastboot Device Information":action(@["fastboot-info",id])
    of "Reboot Fastboot Device":
      if confirm("Reboot fastboot device " & id):action(@["fastboot-reboot",id,token])
    of "Reboot Fastboot Device to Bootloader":
      if confirm("Reboot " & id & " back to bootloader"):action(@["fastboot-reboot-bootloader",id,token])
    else:invalid()

proc category(index:int):bool =
  case index
  of 0:server()
  of 4:wireless()
  of 7:fastboot()
  of 1,2,3,5,6:
    let id=selectDevice()
    if id.len==0:return false
    case index
    of 1:deviceMenu(id)
    of 2:files(id)
    of 3:diagnostics(id)
    of 5:forwarding(id)
    of 6:recovery(id)
    else:invalid()
  else:invalid()
  true

proc selfTest():int =
  if not serial("192.168.1.5:5555") or serial("bad command"):return 1
  if deviceRows("List of devices attached\nABC-123\tdevice model:Example\n",false) != @["ABC-123 device model:Example"]:return 1
  if deviceRows("ABC-123 fastboot\n",true) != @["ABC-123 fastboot [fastboot]"]:return 1
  for bad in ["!bad device\n","bad/serial device\n"]:
    var rejected=false
    try:discard deviceRows(bad,false)
    except ValueError:rejected=true
    if not rejected:return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if args.len>1 or getuid()==0 or getuid()!=geteuid():return 1
  if not dpExecutable(picker) or not dpExecutable(worker):return 1
  let mode=if args.len==0:"all" else:args[0]
  if mode notin ["all","scrcpy"] and mode notin modes:return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  putEnv("PATH",commandPath)
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  putEnv("LABWC_FUZZEL_MANAGED_ICONS","1")
  putEnv("LABWC_FUZZEL_LOG_SCOPE","android-debug-bridge")
  if mode=="scrcpy":
    let id=selectDevice()
    if id.len==0:return 1
    action(@["mirror-screen",id])
    return 0
  if mode!="all" and category(modes.find(mode)):return 0
  while true:
    let chosen=choose("Android Debug Bridge",@categories & @[back])
    if chosen in ["",back]:return 0
    if category(categories.find(chosen)) and mode!="all":return 0
try:quit(main())
except CatchableError:
  stderr.writeLine("fatal: Android Debug Bridge menu failed")
  quit(1)
