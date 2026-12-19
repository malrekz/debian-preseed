# Computer Management navigation, compiled from the existing fixed catalog.
# Fuzzel owns presentation/configuration; administrative workers keep their
# own authorization, transactions and cancellation semantics.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native management menu target".}

import std/[os, posix, strutils]
import desktop_picker_runtime
include management_menu_contract

{.emit: """
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static void management_log(const char *action,int status) {
    const char *path="__INSTALLER_LOG_APPS_SOCKET__";
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    size_t size=strlen(path);
    if (!size || size>=sizeof address.sun_path) return;
    memcpy(address.sun_path,path,size+1);
    time_t now=time(NULL);
    struct tm tm;
    static const char *months[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    if (!localtime_r(&now,&tm) || tm.tm_mon<0 || tm.tm_mon>11) return;
    char packet[512];
    int n=snprintf(packet,sizeof packet,
        "<14>%s %2d %02d:%02d:%02d labwc-fuzzel-action[%ld]: event=completed source=computer-management action=%s status=%d",
        months[tm.tm_mon],tm.tm_mday,tm.tm_hour,tm.tm_min,tm.tm_sec,(long)getpid(),action,status);
    if (n<0 || (size_t)n>=sizeof packet) return;
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return;
    (void)sendto(fd,packet,(size_t)n,MSG_NOSIGNAL,
                 (struct sockaddr *)&address,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+size+1));
    close(fd);
}
""".}
proc logAction(action: cstring,status: cint) {.importc: "management_log",nodecl.}
proc closeRange(first,last: cuint,flags: cint): cint {.importc: "close_range",header: "<unistd.h>".}

const
  rootPrompt = "Computer Management"
  hardwareLabel = "Hardware Tuning"
  backLabel = "Back"
type
  Selection = tuple[status: int,label: string]

proc cancellation(): int =
  if dpOutcomeUnknown(): return 125
  let signal = dpCancel()
  if signal < 0: return 125
  if signal > 0: return 128+int(signal)
  0

proc choose(labels: seq[string],prompt: string): Selection =
  let pending = cancellation()
  if pending != 0: return (pending,"")
  putEnv("LABWC_FUZZEL_ROOT_MENU",if prompt == rootPrompt: "1" else: "0")
  let response = dpRun(@[managementPicker,"computer-management","--dmenu","--prompt",prompt],
                       input=labels.join("\n") & "\n",inputMode=1,limit=4096,timeout=0)
  if dpOutcomeUnknown(): return (125,"")
  if response.status == 1: return (0,"")
  if response.status != 0: return (response.status,"")
  var selected = response.output
  if selected.endsWith("\n"): selected.setLen(selected.len-1)
  if selected in labels: (0,selected) else: (0,"")

proc runAction(arguments: seq[string],action: string): int =
  if arguments.len == 0: return 125
  let pending = cancellation()
  if pending != 0: return pending
  # The foreground action keeps its existing inherited streams and session.
  # Interactive work has no arbitrary wall-clock timeout, but cancellation
  # has the shared bounded TERM/KILL/reap contract.
  let response = dpRun(arguments,inputMode=0,outputMode=0,timeout=0,limit=0)
  logAction(action.cstring,cint(response.status))
  if dpOutcomeUnknown(): return 125
  let cancelled = cancellation()
  if cancelled != 0: return cancelled
  response.status

proc terminalStatus(status: int): bool = status == 3 or status == 125 or status >= 128

proc openHardware(): int =
  # Always display the route, but do not enable unsupported vendors, install
  # packages or bypass the optional exact AppArmor attachment.
  if not dpExecutable(managementHardware):
    let selected = choose(@[backLabel],"Hardware Tuning unavailable: not installed (host enable flags / hardware / addon gates)")
    return selected.status
  let status = runAction(@[managementHardware,"menu"],"labwc-hardware-tuning")
  if terminalStatus(status): return status
  if status != 0:
    let selected = choose(@[backLabel],"Hardware Tuning failed (status " & $status & "): check its notification and hardware-tuning.service logs")
    if selected.status != 0: return selected.status
  0

proc navigate(): int =
  let root = @[hardwareLabel] & managementGroups & @["Exit"]
  while true:
    let selected = choose(root,rootPrompt)
    if selected.status != 0: return selected.status
    if selected.label in ["","Exit"]: return 0
    if selected.label == hardwareLabel:
      let status = openHardware()
      if status != 0: return status
      continue
    let entries = managementLabels(selected.label)
    if entries.len == 0: return 125
    while true:
      let entry = choose(entries & @[backLabel],rootPrompt & " / " & selected.label)
      if entry.status != 0: return entry.status
      if entry.label in ["",backLabel]: break
      if entry.label == hardwareLabel:
        let status = openHardware()
        if status != 0: return status
      else:
        let route = managementAction(selected.label,entry.label)
        let status = runAction(route.argv,route.action)
        if terminalStatus(status): return status

proc main(): int =
  let args = commandLineParams()
  if args == @["--catalog"]:
    # Data-only inspection is also available to the installer smoke check.
    stdout.writeLine(managementCatalog)
    return 0
  if args.len != 0 and args != @["--graphical"]: return 2
  if getuid() == 0 or getuid() != geteuid(): return 2
  if closeRange(3,high(cuint),0) != 0: return 2
  let runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid()
  if getEnv("XDG_RUNTIME_DIR") == runtime and dpOverlay(runtime): return 0
  if dpInit() != 0: return 2
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  putEnv("LABWC_FUZZEL_MANAGED_ICONS","1")
  putEnv("LABWC_FUZZEL_ROOT_MENU","0")
  putEnv("LABWC_FUZZEL_LOG_SCOPE","computer-management")
  putEnv("LABWC_FUZZEL_PALETTE","computer-management")
  navigate()

try:
  let status = main()
  if status == 130: quit(0) # Preserve the reference interactive Ctrl-C exit.
  quit(status)
except CatchableError:
  stderr.writeLine("Computer Management: menu transport failed")
  quit(2)
