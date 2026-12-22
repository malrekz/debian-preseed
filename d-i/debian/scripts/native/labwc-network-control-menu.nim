# Native unprivileged NetworkManager navigation. The existing network
# control action remains the sole owner of profile changes and authorization.
import std/[os, posix, strutils, sets, algorithm]
from std/unicode import Rune, toUTF8, validateUtf8, runes
import desktop_picker_runtime

const
  picker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-network-control-action"
  nmcli = "__INSTALLER_PATH_DIR_USR__/bin/nmcli"
  sysNet = "__INSTALLER_PATH_DIR_SYS__/class/net"
  wireguardRoot = "__INSTALLER_PATH_DIR_DATA__/config/network/wireguard"
  back = "← Back"
  confirmed = "confirmed-network-action"
  uuidPattern = "\\A[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\\z"
  interfacePattern = "\\A[A-Za-z0-9_.:-]{1,64}\\z"
  connections = ["Activate Saved Connection","Deactivate Active Connection","Enable Ethernet Adapter",
    "Disable Ethernet Adapter","Connect WiFi Network","Enable WiFi Adapter","Disable WiFi Adapter",
    "Generate Random MAC Addresses"]
  vpn = ["Activate VPN Connection","Deactivate VPN Connection","Import OpenVPN Profile"]
  wireguard = ["Activate WireGuard Connection","Deactivate WireGuard Connection","Import WireGuard Profile"]
  dns = ["Show DNS Status","Restore Automatic DNS","Set Custom DNS Servers","Flush DNS Cache"]
  roots = ["⮞ Connection Profiles","⮞ VPN Connections","⮞ WireGuard Connections","⮞ DNS Configuration"]
  singles = ["wireguard-activate","wireguard-deactivate","wireguard-import","dns-status",
    "dns-restore","dns-custom","dns-flush"]

{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
struct network_scan {
    char *out;
    size_t size, used;
    unsigned files, entries, dirs;
    long long deadline;
};
static long long network_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)) return 0;
    return (long long)ts.tv_sec*1000000000LL+ts.tv_nsec;
}
static int network_budget(struct network_scan *scan) {
    return scan->files<300 && scan->entries<8000 && network_now()<scan->deadline;
}
static void network_scan_dir(int fd,const char *prefix,dev_t device,
                             const char *suffix,unsigned depth,struct network_scan *scan) {
    if (scan->dirs>=256 || !network_budget(scan)) { close(fd); return; }
    DIR *dir=fdopendir(fd);
    if (!dir) { close(fd); return; }
    ++scan->dirs;
    while (network_budget(scan)) {
        struct dirent *entry=readdir(dir);
        if (!entry) break;
        const char *name=entry->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..")) continue;
        ++scan->entries;
        struct stat st;
        if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) continue;
        char path[4096];
        int n=snprintf(path,sizeof path,"%s/%s",prefix,name);
        if (n<0 || (size_t)n>=sizeof path || strpbrk(path,"\r\n")) continue;
        if (S_ISDIR(st.st_mode) && depth && st.st_dev==device && scan->dirs<256) {
            int child=openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (child<0) continue;
            struct stat actual;
            if (fstat(child,&actual) || actual.st_dev!=st.st_dev || actual.st_ino!=st.st_ino) {
                close(child); continue;
            }
            network_scan_dir(child,path,device,suffix,depth-1,scan);
        } else if (S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=1048576) {
            const char *end=strrchr(name,'.');
            if (!end || strcasecmp(end,suffix)) continue;
            if ((size_t)n+1>scan->size-scan->used) break;
            memcpy(scan->out+scan->used,path,(size_t)n);
            scan->used+=(size_t)n; scan->out[scan->used++]='\n'; ++scan->files;
        }
    }
    closedir(dir);
}
static size_t network_files(const char *home,const char *wg,int openvpn,char *out,size_t cap) {
    struct network_scan scan={.out=out,.size=cap,.deadline=network_now()+3000000000LL};
    const char *children[]={"Downloads","Documents","Desktop",""};
    int homefd=open(home,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (homefd<0) return 0;
    struct stat owner;
    if (fstat(homefd,&owner) || owner.st_uid!=getuid() || owner.st_mode&0022) {
        close(homefd); return 0;
    }
    for (unsigned i=0;i<(openvpn?4U:1U) && network_budget(&scan);++i) {
        char path[4096];
        int n=openvpn?snprintf(path,sizeof path,"%s%s%s",home,*children[i]?"/":"",children[i]):
                      snprintf(path,sizeof path,"%s",wg);
        if (n<0 || (size_t)n>=sizeof path) continue;
        int fd=openvpn?openat(homefd,*children[i]?children[i]:".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC):
                       open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) continue;
        struct stat st;
        if (fstat(fd,&st)) { close(fd);continue; }
        network_scan_dir(fd,path,st.st_dev,openvpn?".ovpn":".conf",openvpn?3:1,&scan);
    }
    close(homefd);
    return scan.used;
}
""".}
proc filesRaw(home,wg:cstring; openvpn:cint; output:pointer; cap:csize_t):csize_t {.importc:"network_files",nodecl.}
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}

proc pending(): int =
  let sig=dpCancel()
  if dpOutcomeUnknown() or sig<0: return 125
  if sig>0: return 128+int(sig)
  0

proc pick(rows:seq[string]; prompt:string; freeText=false):string =
  let status=pending()
  if status!=0: quit(status)
  var input=""
  for row in rows:
    if row.len==0 or validateUtf8(row) != -1 or '\0' in row or '\r' in row or '\n' in row:
      raise newException(ValueError,"invalid menu row")
    input.add(row & "\n")
  if freeText or input.len==0: input="\n"
  let reply=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],input=input,
                  inputMode=1,limit=16384,timeout=120000)
  if reply.status==1: return ""
  if reply.status==3 or reply.status==125 or reply.status>=128: quit(reply.status)
  if reply.status!=0: raise newException(ValueError,"picker failed")
  result=reply.output.strip(leading=false,chars={'\n'})
  if validateUtf8(result) != -1 or '\0' in result or '\r' in result or '\n' in result: return ""
  if freeText:
    if result.len>4096: return ""
    for ch in result.runes:
      if dpControl(ch): return ""
  elif result notin rows: result=""

proc fields(line:string; count:int):seq[string] =
  var value=""
  var escaped=false
  for ch in line:
    if escaped: value.add(ch); escaped=false
    elif ch=='\\': escaped=true
    elif ch==':': result.add(value); value=""
    else: value.add(ch)
  if escaped: raise newException(ValueError,"truncated NetworkManager field")
  result.add(value)
  if result.len!=count: raise newException(ValueError,"malformed NetworkManager data")

proc clean(value:string; limit:int):string =
  if validateUtf8(value) != -1: return ""
  var count=0
  for ch in value.runes:
    if count>=limit: break
    if dpControl(ch): result.add(' ')
    else: result.add(ch.toUTF8())
    inc count
  result=result.strip()

proc query(args:seq[string]; timeout=15000):string =
  let reply=dpRun(@[nmcli] & args,limit=262144,timeout=timeout,quiet=true)
  if reply.status==125 or reply.status>=128: quit(reply.status)
  if reply.status==0: result=reply.output

proc chooseConnection(kind,state:string):string =
  var active=initHashSet[string]()
  if state=="active":
    for line in query(@["--terse","--fields","UUID","connection","show","--active"]).splitLines():
      let id=line.strip()
      if dpRegex(uuidPattern,id): active.incl(id)
  let output=query(@["--terse","--escape","yes","--fields","UUID,TYPE,NAME","connection","show"],20000)
  var seen=initHashSet[string]()
  var rows:seq[string]
  var n=0
  for line in output.splitLines():
    if line.len==0: continue
    inc n
    if n>200: break
    let row=fields(line,3)
    let id=row[0]
    if not dpRegex(uuidPattern,id) or id in seen: raise newException(ValueError,"invalid connection identity")
    seen.incl(id)
    if kind!="all" and row[1]!=kind: continue
    if state=="active" and id notin active: continue
    let name=clean(row[2],80)
    let category=clean(row[1],32)
    rows.add(id & "  " & (if name.len==0:"unnamed" else:name) &
             " [" & (if category.len==0:"unknown" else:category) & "]")
  let selected=pick(rows,"Select connection")
  if selected.len>=36:
    let id=selected[0..<36]
    if dpRegex(uuidPattern,id): return id

proc chooseAdapter(kind:string):string =
  var names=initHashSet[string]()
  for line in query(@["--terse","--fields","DEVICE,TYPE","device","status"]).splitLines():
    let sep=line.find(':')
    if sep>0 and line[sep+1..^1]==kind and dpRegex(interfacePattern,line[0..<sep]):
      names.incl(line[0..<sep])
  try:
    var n=0
    for entry in walkDir(sysNet):
      let path = entry.path
      inc n
      if n>1024: break
      let name=path.extractFilename()
      if dpRegex(interfacePattern,name) and dirExists(path/"device") and
          ((kind=="wifi")==dirExists(path/"wireless")): names.incl(name)
  except OSError: discard
  var rows:seq[string]
  for name in names: rows.add(name)
  rows.sort()
  pick(rows,kind & " adapter")

proc chooseFile(kind:string):string =
  let home=dpHome()
  if home.len==0: return ""
  var data=newString(300*4096)
  let n=filesRaw(home.cstring,wireguardRoot.cstring,(if kind=="openvpn": 1.cint else: 0.cint),addr data[0],csize_t(data.len))
  if n>csize_t(data.len): raise newException(ValueError,"invalid discovery bound")
  data.setLen(int(n))
  var unique=initHashSet[string]()
  for path in data.splitLines():
    if path.len==0 or validateUtf8(path) != -1: continue
    var valid=true
    for ch in path.runes:
      if dpControl(ch): valid=false; break
    if valid: unique.incl(path)
  var rows:seq[string]
  for path in unique: rows.add(path)
  rows.sort()
  pick(rows,"Import " & kind & " profile")

proc confirm(prompt:string):bool =
  pick(@["Cancel","Continue with network change"],prompt)=="Continue with network change"

proc action(args:seq[string]):int =
  let reply=dpRun(@[worker] & args,inputMode=0,outputMode=0,limit=0,timeout=120000)
  if reply.status==125:
    stderr.writeLine("network action outcome unknown; do not retry automatically")
    quit(4)
  if reply.status>=128: quit(reply.status)
  if reply.status!=0: stderr.writeLine("network action returned status ",reply.status,": ",args[0])
  if reply.status==3: return 1
  reply.status

proc connectionAction(command,kind,state:string):int =
  let id=chooseConnection(kind,state)
  if id.len!=0: return action(@[command,id])
  0

proc importAction(kind,prompt:string):int =
  let path=chooseFile(kind)
  if path.len!=0 and confirm(prompt): return action(@["import-" & kind,path,confirmed])
  0

proc dnsAction(custom:bool):int =
  let id=chooseConnection("all","saved")
  if id.len==0: return 0
  if custom:
    let servers=pick(@[],"DNS IPs separated by spaces or commas",true)
    if servers.len!=0 and confirm("Apply custom DNS to selected connection"):
      return action(@["set-custom-dns",id,servers,confirmed])
  elif confirm("Restore automatic DNS for selected connection"):
    return action(@["restore-automatic-dns",id,confirmed])
  0

proc execute(label:string):int =
  case label
  of "Activate Saved Connection": connectionAction("activate-connection","all","saved")
  of "Deactivate Active Connection": connectionAction("deactivate-connection","all","active")
  of "Activate VPN Connection": connectionAction("activate-vpn","vpn","saved")
  of "Deactivate VPN Connection": connectionAction("deactivate-vpn","vpn","active")
  of "Activate WireGuard Connection": connectionAction("activate-wireguard","wireguard","saved")
  of "Deactivate WireGuard Connection": connectionAction("deactivate-wireguard","wireguard","active")
  of "Import OpenVPN Profile": importAction("openvpn","Import selected OpenVPN profile")
  of "Import WireGuard Profile": importAction("wireguard","Import selected WireGuard profile")
  of "Show DNS Status": action(@["show-dns-status"])
  of "Restore Automatic DNS": dnsAction(false)
  of "Set Custom DNS Servers": dnsAction(true)
  of "Flush DNS Cache":
    if confirm("Flush managed DNS caches"): action(@["flush-dns-cache",confirmed]) else: 0
  of "Generate Random MAC Addresses":
    if confirm("Randomize saved physical network profiles"): action(@["randomize-macs",confirmed]) else: 0
  of "Enable Ethernet Adapter","Disable Ethernet Adapter","Connect WiFi Network","Enable WiFi Adapter","Disable WiFi Adapter":
    let ethernet=label in ["Enable Ethernet Adapter","Disable Ethernet Adapter"]
    let name=chooseAdapter(if ethernet:"ethernet" else:"wifi")
    if name.len==0: return 0
    let command=case label
      of "Enable Ethernet Adapter": "enable-ethernet"
      of "Disable Ethernet Adapter": "disable-ethernet"
      of "Connect WiFi Network": "configure-wifi"
      of "Enable WiFi Adapter": "enable-wifi"
      else: "disable-wifi"
    action(@[command,name])
  else: 1

proc category(labels:seq[string]; prompt:string):int =
  while true:
    let selected=pick(labels & @[back],prompt)
    if selected in ["",back]: return 0
    let status=execute(selected)
    if status in [4,75,125] or status>=128: return status

proc navigate(section:string):int =
  case section
  of "connections": category(@connections,"Connection Profiles")
  of "vpn": category(@vpn,"VPN Connections")
  of "wireguard": category(@wireguard,"WireGuard Connections")
  of "dns": category(@dns,"DNS Configuration")
  else: 1

proc main():int =
  let args=commandLineParams()
  if args.len>1 or (args.len==1 and args[0] notin singles and args[0] notin ["main","connections","vpn","wireguard","dns"]): return 1
  if getuid()==0 or getuid()!=geteuid(): return 1
  for path in [picker,worker,nmcli]:
    if posix.access(path.cstring,X_OK)!=0: return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0: return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  if args.len==1 and args[0] in singles:
    let index=singles.find(args[0])
    let labels=[wireguard[0],wireguard[1],wireguard[2],dns[0],dns[1],dns[2],dns[3]]
    return execute(labels[index])
  if args.len==1 and args[0]!="main": return navigate(args[0])
  let sections=["connections","vpn","wireguard","dns"]
  while true:
    let selected=pick(@roots & @[back],"Network Management")
    if selected in ["",back]: return 0
    let status=navigate(sections[roots.find(selected)])
    if status!=0: return status

try:
  quit(main())
except CatchableError:
  stderr.writeLine("network control menu failed")
  quit(1)
