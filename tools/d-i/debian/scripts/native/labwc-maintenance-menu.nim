# Native maintenance navigation; only device/service/path selection enters
# the private discovery worker. Existing authorized actions own all mutations.
import std/[os,posix,strutils]
from std/unicode import validateUtf8, runes
import desktop_picker_runtime
include maintenance_menu_contract

const
  picker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  discovery = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-maintenance-discovery"
  systemAction = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-action"
  recoveryAction = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-recovery-action"
  securityAction = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-security-action"
  firewall = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-firewall-menu"
  external = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-external-drives"
  timeshiftConfig = "__INSTALLER_PATH_FILE_TIMESHIFT_CONFIG__"
  back = "← Back"
  apps = [("Bitwarden","bitwarden"),("Chromium","chromium"),("Code","code"),("QoreDB","qoredb"),
    ("Filen","filen"),("KeePassXC","keepassxc"),("Ledger Live","ledger-live"),
    ("Microsoft Edge","microsoft-edge"),("Mullvad Browser","mullvad-browser"),("Obsidian","obsidian"),
    ("Postman","postman"),("qBittorrent","qbittorrent"),("RetroArch","retroarch"),("Sleek","sleek"),
    ("Spotify","spotify"),("SQLite Browser","sqlitebrowser"),("Telegram Desktop","telegram-desktop"),
    ("Totem","totem"),("Tuta Mail","tuta-mail"),("Vivaldi","vivaldi")]

proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc terminalStatus(status:int):bool = status in [75,124,125] or status>=128

proc validText(value:string; maxBytes=4096):bool =
  if value.len>maxBytes or validateUtf8(value) != -1 or '\0' in value or '\r' in value or '\n' in value: return false
  for ch in value.runes:
    if dpControl(ch): return false
  true

proc pick(rows:seq[string]; prompt:string; freeText=false):string =
  var input=""
  for row in rows:
    if row.len==0 or not validText(row): raise newException(ValueError,"invalid menu row")
    input.add(row & "\n")
  if freeText or input.len==0: input="\n"
  let reply=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],input=input,inputMode=1,timeout=120000,limit=16384)
  if reply.status==1: return ""
  if reply.status==3 or terminalStatus(reply.status): quit(reply.status)
  if reply.status!=0: raise newException(ValueError,"picker failed")
  result=reply.output.strip(leading=false,chars={'\n'})
  if not validText(result) or (not freeText and result notin rows): result=""

proc choose(rows:seq[string]; prompt:string):string = pick(rows & @[back],prompt)
proc confirm(prompt, continuation:string):bool = pick(@["Cancel",continuation],prompt)==continuation

proc invoke(path:string; args:seq[string]; propagateClose=false):int =
  if posix.access(path.cstring,X_OK)!=0: return 1
  let reply=dpRun(@[path] & args,inputMode=0,outputMode=0,limit=0,timeout=900000)
  if reply.status!=0: stderr.writeLine("maintenance action returned status ",reply.status)
  if terminalStatus(reply.status) or (propagateClose and reply.status==3): quit(reply.status)
  reply.status

proc discover(kind:string):string =
  let reply=dpRun(@[discovery,"--discover",kind],timeout=150000,limit=8192)
  if reply.status==3 or terminalStatus(reply.status): quit(reply.status)
  if reply.status!=0: raise newException(ValueError,"discovery failed")
  result=reply.output.strip(leading=false,chars={'\n'})
  if not validText(result): result=""

proc listed(command,prompt:string):string =
  let reply=dpRun(@[securityAction,command],timeout=15000,limit=262144)
  if terminalStatus(reply.status): quit(reply.status)
  if reply.status!=0: return ""
  var rows:seq[string]
  for line in reply.output.splitLines():
    if rows.len>=400: break
    if line.len>0 and validText(line): rows.add(line)
  pick(rows,prompt)

proc confirmedSystem(command,prompt:string; extra:seq[string] = @[]):int =
  if confirm(prompt,"Continue with authorized system action"):
    return invoke(systemAction,@[command] & extra & @["confirmed-system-action"])
  0

proc confirmedRecovery(command,prompt:string):int =
  if confirm(prompt,"Continue with authorized recovery action"):
    return invoke(recoveryAction,@[command,"confirmed-recovery-action"])
  0

proc confirmedSecurity(command,prompt,continuation,token:string; extra:seq[string] = @[]):int =
  if confirm(prompt,continuation):
    return invoke(securityAction,@[command] & extra & @[token])
  0

proc timeshiftEnabled():bool =
  var meta:DesktopMeta
  dpMeta(timeshiftConfig,meta) and (meta[2] and 0o170000'u64)==0o100000'u64

proc nvme(command:string):int =
  let path=discover("nvme")
  if path.len>0: return invoke(systemAction,@[command,path])
  0

proc systemEntry(label:string):int =
  case label
  of "Manage External Drives": invoke(external,@[],true)
  of "Inspect Service and Logs":
    let service=discover("service")
    if service.len>0: invoke(systemAction,@["inspect-service",service]) else: 0
  of "Apply Firmware Updates": confirmedSystem("apply-firmware-updates","Apply available firmware updates")
  of "Run Unattended Upgrades Now": confirmedSystem("run-unattended-upgrades","Run unattended upgrades now")
  of "Restart PipeWire": confirmedSystem("restart-pipewire","Restart PipeWire services")
  of "Restart WirePlumber": confirmedSystem("restart-wireplumber","Restart WirePlumber")
  of "Rotate and Vacuum Journals by Time":
    let labels=["3 days","7 days","14 days","30 days"]
    let index=labels.find(pick(@labels,"Journal retention"))
    if index<0: return 0
    let value=["3d","7d","14d","30d"][index]
    confirmedSystem("journal-vacuum-time","Rotate journals and retain " & value,@[value])
  of "Rotate and Vacuum Journals by Size":
    let labels=["256 MiB","512 MiB","1 GiB","2 GiB"]
    let index=labels.find(pick(@labels,"Maximum journal size"))
    if index<0: return 0
    let value=["256M","512M","1G","2G"][index]
    confirmedSystem("journal-vacuum-size","Rotate journals and cap usage at " & value,@[value])
  of "Show NVMe SMART Health": nvme("nvme-smart-health")
  of "Show NVMe Firmware Slots": nvme("nvme-firmware-slots")
  of "Show NVMe Identify Data": nvme("nvme-identify-data")
  of "Show NVMe SMART via smartctl": nvme("nvme-smartctl")
  else:
    let command=maintenanceSystemAction(label)
    if command.len>0: invoke(systemAction,@[command]) else: 1

proc grouped(recovery:bool) =
  let groups=if recovery: maintenanceRecoveryGroups else: maintenanceSystemGroups
  let title=if recovery: "Recovery" else: "Maintenance"
  while true:
    let group=choose(groups,title)
    if group in ["",back]: return
    var rows=if recovery: maintenanceRecoveryEntries(group) else: maintenanceSystemEntries(group)
    if recovery and not timeshiftEnabled():
      let i=rows.find("Create Timeshift Recovery Snapshot")
      if i>=0: rows.delete(i)
    while true:
      let label=choose(rows,title & " / " & group)
      if label in ["",back]: break
      if recovery:
        let command=maintenanceRecoveryAction(group,label)
        if command.len==0: quit(1)
        if command=="create-timeshift-snapshot" and not timeshiftEnabled(): continue
        let prompt=maintenanceRecoveryPrompt(label)
        if prompt.len>0: discard confirmedRecovery(command,prompt)
        else: discard invoke(recoveryAction,@[command])
      else: discard systemEntry(label)

proc appChoice():string =
  var rows:seq[string]
  for entry in apps: rows.add(entry[0])
  let selected=pick(rows,"AppArmor application")
  for entry in apps:
    if selected==entry[0]: return entry[1]

proc securityFixed(command:string; extra:seq[string] = @[]):int = invoke(securityAction,@[command] & extra)

proc fileAction(kind,command:string; verify=false):int =
  let path=discover(kind)
  if path.len==0: return 0
  if verify:
    let digest=pick(@[],"Expected SHA-256 (64 hexadecimal characters)",true)
    if digest.len==0: return 0
    return securityFixed(command,@[path,digest])
  securityFixed(command,@[path])

proc draftAction(label:string):int =
  result = 1
  case label
  of "Easyprof Draft","Autodep Base Draft","Genprof Interactive Draft":
    let path=pick(@[],"Absolute executable path",true)
    if not path.startsWith("/"): return 0
    let command=case label
      of "Easyprof Draft": "aa-easyprof"
      of "Autodep Base Draft": "aa-autodep"
      else: "aa-genprof"
    result = confirmedSecurity(command,"Generate an " & label.toLowerAscii() & " for " & path,
      "Continue with AppArmor profile tool","confirmed-apparmor-profile-tool",@[path])
  of "Logprof Draft Update":
    result = confirmedSecurity("aa-logprof","Generate draft updates from __INSTALLER_LOG_APPARMOR_FILE__",
      "Continue with AppArmor profile tool","confirmed-apparmor-profile-tool")
  of "List Drafts": result = securityFixed("apparmor-list-drafts")
  of "Validate Drafts": result = securityFixed("apparmor-validate-drafts")
  of "Activate Selected Draft":
    let selected=listed("--list-apparmor-draft-candidates","Select AppArmor draft")
    let at=selected.find('/')
    if at<=0 or selected[0..<at] notin ["easyprof","drafts"]: return 0
    result = confirmedSecurity("apparmor-activate-draft","Validate and activate " & selected & "; existing profiles are backed up first",
      "Continue with AppArmor draft activation","confirmed-apparmor-draft-activation",@[selected[0..<at],selected[at+1..^1]])
  else: discard

proc modeAction(label:string):int =
  result = 1
  case label
  of "Show App Modes": result = securityFixed("apparmor-application-modes")
  of "Generate New Rules":
    result = confirmedSecurity("generate-apparmor-rules","Generate validated local AppArmor rules from managed DENIED events",
      "Continue with AppArmor rule generation","confirmed-apparmor-rule-generation")
  of "Enforce All","Complain All":
    let mode=if label=="Enforce All":"enforce" else:"complain"
    result = confirmedSecurity("set-apparmor-desktop-state","Set every managed application and wrapper AppArmor profile to " & mode,
      "Continue with all-profile AppArmor mode change","confirmed-apparmor-desktop-state-change",@[mode])
  of "Unload AppArmor Profile","Load AppArmor Profile":
    let mode=if label.startsWith("Unload"):"unload" else:"load"
    let selected=listed("--list-apparmor-profile-candidates","Select AppArmor profile to " & mode)
    if selected.len==0: return 0
    result = confirmedSecurity("set-apparmor-profile-state",mode.capitalizeAscii() & " " & selected & " and its children",
      "Continue with AppArmor profile change","confirmed-apparmor-profile-state-change",@[mode,selected])
  of "Set App Mode":
    let app=appChoice()
    if app.len==0: return 0
    let mode=pick(@["Enforce","Complain"],"AppArmor profile mode").toLowerAscii()
    if mode.len==0: return 0
    result = confirmedSecurity("set-apparmor-application-mode","Set " & app & " application profiles to " & mode & "; required launch profiles remain loaded",
      "Continue with AppArmor mode change","confirmed-apparmor-mode-change",@[app,mode])
  of "Set App Audit Logging":
    let app=appChoice()
    if app.len==0: return 0
    let mode=pick(@["Enable Audit Mode","Disable Audit Mode"],"AppArmor audit mode")
    if mode.len==0: return 0
    let selectedMode=if mode.startsWith("Enable"):"enable" else:"disable"
    result = confirmedSecurity("set-apparmor-application-audit","Set " & app & " AppArmor audit mode",
      "Continue with AppArmor audit change","confirmed-apparmor-audit-change",@[app,selectedMode])
  of "Reload Modes & Clear Audit":
    result = confirmedSecurity("reload-apparmor-modes","Reload modes and clear temporary audit flags",
      "Continue with AppArmor reload","confirmed-apparmor-reload")
  else: discard

proc simpleSecurity(rows:seq[(string,string)]; prompt:string) =
  var labels:seq[string]
  for row in rows: labels.add(row[0])
  while true:
    let choice=choose(labels,prompt)
    if choice in ["",back]: return
    for row in rows:
      if row[0]==choice:
        if row[1]=="@service":
          let value=discover("service")
          if value.len>0: discard securityFixed("inspect-service",@[value])
        elif row[1]=="@clamav-file": discard fileAction("clamav-file","scan-file-clamav")
        elif row[1]=="@clamav-folder": discard fileAction("clamav-folder","scan-folder-clamav")
        elif row[1]=="@hash-file": discard fileAction("hash-file","retrieve-file-hashes")
        elif row[1]=="@hash-folder": discard fileAction("hash-folder","create-folder-hash-manifest")
        elif row[1]=="@verify-file": discard fileAction("verify-file","verify-file-sha256",true)
        elif row[1]=="@reload":
          discard confirmedSecurity("reload-apparmor-service","Reload every installed AppArmor profile",
            "Continue with AppArmor service reload","confirmed-apparmor-service-reload")
        else: discard securityFixed(row[1])
        break

proc apparmor() =
  while true:
    case choose(@["⮞ Status & Events","⮞ Profile Drafts","⮞ App Modes","⮞ Policy Tools"],"Endpoint Security — AppArmor")
    of "",back: return
    of "⮞ Status & Events":
      simpleSecurity(@[("AppArmor Status","apparmor-status"),("Kernel Enablement","apparmor-enabled"),
        ("Unconfined Network Processes","apparmor-unconfined"),("Features ABI","apparmor-features-abi"),
        ("Complain Events (24h)","audit-apparmor-complain"),("Denied Events (24h)","audit-apparmor-denied")],"AppArmor — Status & Events")
    of "⮞ Profile Drafts":
      while true:
        let label=choose(@["Easyprof Draft","Autodep Base Draft","Logprof Draft Update","Genprof Interactive Draft","List Drafts","Validate Drafts","Activate Selected Draft"],"AppArmor — Profile Drafts")
        if label in ["",back]: break
        discard draftAction(label)
    of "⮞ App Modes":
      while true:
        let label=choose(@["Show App Modes","Generate New Rules","Enforce All","Complain All","Unload AppArmor Profile","Load AppArmor Profile","Set App Mode","Set App Audit Logging","Reload Modes & Clear Audit"],"AppArmor — App Modes")
        if label in ["",back]: break
        discard modeAction(label)
    of "⮞ Policy Tools":
      simpleSecurity(@[("Disabled Profiles","apparmor-list-disabled-profiles"),("Preview Unknown Cleanup","aa-remove-unknown-dry-run"),
        ("Reload AppArmor Service","@reload")],"AppArmor — Policy Tools")
    else: quit(1)

proc endpoint() =
  while true:
    case choose(@["⮞ Security Auditing","⮞ Malware & Rootkit Scanning","⮞ Vulnerability & Integrity","⮞ AppArmor","⮞ Firewall Security"],"Endpoint Security")
    of "",back: return
    of "⮞ Security Auditing":
      simpleSecurity(@[("Audit Security Posture (lynis)","audit-security-posture"),("Service Security Analysis","analyze-services"),
        ("Inspect Specific Service","@service"),("Check Firmware Security","check-firmware-security"),("Check CPU Mitigations","check-cpu-mitigations")],
        "Endpoint Security — Security Auditing")
    of "⮞ Malware & Rootkit Scanning":
      simpleSecurity(@[("Run Rootkit Scan (rkhunter)","scan-rootkits-rkhunter"),("Run Rootkit Scan (chkrootkit)","scan-rootkits-chkrootkit"),
        ("Show ClamAV Signature Status","show-clamav-signature-status"),("Scan File with ClamAV","@clamav-file"),
        ("Scan Folder Recursively with ClamAV","@clamav-folder"),("Update ClamAV Signatures","update-clamav-signatures")],
        "Endpoint Security — Malware & Rootkits")
    of "⮞ Vulnerability & Integrity":
      simpleSecurity(@[("Check Known Vulnerabilities","check-known-vulnerabilities"),("Retrieve File Hashsums (SHA-256/SHA-512)","@hash-file"),
        ("Create Folder Tree SHA-256 Manifest","@hash-folder"),("Verify File Against SHA-256","@verify-file")],
        "Endpoint Security — Vulnerability & Integrity")
    of "⮞ AppArmor": apparmor()
    of "⮞ Firewall Security": discard invoke(firewall,@[],true)
    else: quit(1)

proc main():int =
  let args=commandLineParams()
  if args == @["--catalog"]:
    stdout.writeLine(maintenanceCatalog)
    return 0
  if args.len>2 or (args.len==1 and args[0] notin ["security","system","recovery"]): return 1
  if args.len==2 and not ((args[0]=="system" and args[1] in ["nvme-smart-health","nvme-firmware-slots","nvme-identify-data"]) or
                         args == @["recovery","create-timeshift-snapshot"]): return 1
  if getuid()==0 or getuid()!=geteuid(): return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0: return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  if args.len==2:
    if args[0]=="system": return nvme(args[1])
    if not timeshiftEnabled(): return 1
    return confirmedRecovery(args[1],"Create Timeshift recovery snapshot")
  if args.len==1:
    case args[0]
    of "system": grouped(false)
    of "recovery": grouped(true)
    of "security": endpoint()
    else: return 1
    return 0
  while true:
    case choose(@["⮞ Endpoint Security","⮞ System","⮞ Troubleshooting"],"Maintenance")
    of "",back: return 0
    of "⮞ Endpoint Security": endpoint()
    of "⮞ System": grouped(false)
    of "⮞ Troubleshooting": grouped(true)
    else: return 1

try:
  quit(main())
except CatchableError:
  stderr.writeLine("maintenance menu failed")
  quit(1)
