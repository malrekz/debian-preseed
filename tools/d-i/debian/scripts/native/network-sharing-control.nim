## Fixed NFS manager request admission. PID 1 and Polkit retain authorization
## and job ownership. The helper replaces itself with systemctl so the
## caller's terminal, timeout and process identity are preserved.
import std/[json, os, posix, sets, strutils]
import native_serialization, native_trusted_paths, native_process

const
  etcRoot = "__INSTALLER_PATH_DIR_ETC__"
  manager = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  reportUnit = "network-sharing-report.service"
  serverUnit = "nfs-server.service"
  mountProperties = "--property=LoadState,ActiveState,SubState,What,Where,Type"
  statusProperties = "--property=Id,LoadState,ActiveState,SubState,Result"

type Sharing = object
  server, client: bool
  clientMount, sharingMount, sharingBind: string

proc reject() {.noreturn.} =
  raise newException(ValueError,"invalid managed sharing operation")

proc validMount(value: string):bool =
  result = false
  if value.len notin 7..255 or value[0]=='-' or not value.endsWith(".mount"):
    return false
  var i=0
  while i<value.len:
    if value[i] in {'A'..'Z','a'..'z','0'..'9','_','.','-'}:
      inc i
    elif value[i]=='\\' and i+3<value.len and value[i+1]=='x' and
        value[i+2] in {'0'..'9','a'..'f'} and value[i+3] in {'0'..'9','a'..'f'}:
      i+=4
    else:return false
  result = true

proc mountField(data:JsonNode; key:string):string =
  if not data.hasKey(key) or data[key].kind!=JString:reject()
  result=data[key].getStr()
  if not validMount(result):reject()

proc loadSharing(data:JsonNode):Sharing =
  if data.kind!=JObject or not data.hasKey("version") or data["version"].kind!=JInt or
      data["version"].getInt()!=3 or not data.hasKey("profile") or
      data["profile"].kind!=JObject:reject()
  for key in ["server_enabled","client_enabled"]:
    if not data.hasKey(key) or data[key].kind!=JBool:reject()
  for key in ["client_automount","client_bind_automount","server_bind_automount"]:
    if data.hasKey(key):reject()
  result=Sharing(server:data["server_enabled"].getBool(),client:data["client_enabled"].getBool(),
    clientMount:mountField(data,"client_mount"),sharingMount:mountField(data,"sharing_mount"),
    sharingBind:mountField(data,"sharing_bind_mount"))

proc managerRequest(config:Sharing; args:seq[string]):seq[string] =
  if args.len notin 2..17:reject()
  let verb=args[0]
  if verb=="--mount-state":
    if args.len!=2 or not config.client or args[1]!=config.clientMount:reject()
    return @[manager,"--system","--no-pager","show",mountProperties,"--",config.clientMount]
  var allowed=initHashSet[string]()
  case verb
  of "show":
    for unit in ["nftables.service",config.sharingMount,config.sharingBind]:allowed.incl(unit)
    if config.server or config.client:
      allowed.incl("network-sharing-identity.service")
      allowed.incl(reportUnit)
    if config.server:
      for unit in [serverUnit,"nfs-mountd.service","nfs-idmapd.service"]:allowed.incl(unit)
    if config.client:
      allowed.incl("nfs-client.target")
      allowed.incl(config.clientMount)
  of "start","stop":
    if config.server:allowed.incl(serverUnit)
    if config.client:allowed.incl(config.clientMount)
    if verb=="start" and (config.server or config.client):allowed.incl(reportUnit)
  of "restart","reload":
    if config.server:allowed.incl(serverUnit)
  else:reject()
  var seen=initHashSet[string]()
  for unit in args[1..^1]:
    if unit notin allowed or unit in seen:reject()
    seen.incl(unit)
  result= @[manager,"--system","--no-pager","--no-legend",verb]
  if verb=="show":result.add(statusProperties)
  result.add("--")
  result.add(args[1..^1])

proc selfTest():int =
  let config=loadSharing(parseManagedJson("""{"version":3,"server_enabled":true,"client_enabled":true,"profile":{},"client_mount":"data-share.mount","sharing_mount":"data-sharing.mount","sharing_bind_mount":"home-user-Sharing.mount"}""",65536))
  if not validMount("data-share\\x2dname.mount") or validMount("--foreign.mount") or
      validMount("data/share.mount") or validMount("bad\\xzz.mount"):return 1
  if managerRequest(config,@["start",config.clientMount])!=
      @[manager,"--system","--no-pager","--no-legend","start","--",config.clientMount]:return 1
  if managerRequest(config,@["--mount-state",config.clientMount])[^3]!=mountProperties:return 1
  var disabled=config
  disabled.server=false
  disabled.client=false
  for args in [@["stop",reportUnit],@["restart",config.clientMount],@["start","nftables.service"],
                @["show",config.clientMount,config.clientMount],@["--mount-state",serverUnit],
                @["start","--no-block"],@["daemon-reload","nftables.service"]]:
    var denied=false
    try:discard managerRequest(config,args)
    except ValueError:denied=true
    if not denied:return 1
  for args in [@["start",serverUnit],@["--mount-state",config.clientMount],@["show",reportUnit]]:
    var denied=false
    try:discard managerRequest(disabled,args)
    except ValueError:denied=true
    if not denied:return 1
  if managerRequest(disabled,@["show",disabled.sharingMount])[^1]!=disabled.sharingMount:return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if getuid()!=geteuid():reject()
  for path in ["/",etcRoot,etcRoot & "/network-sharing"]:
    if systemOwnerUid(path)!=0:reject()
  let config=loadSharing(parseManagedJson(readTrustedFile(etcRoot,etcRoot & "/network-sharing/config.json",65536),65536))
  let argv=managerRequest(config,args)
  var st:Stat
  if lstat(manager.cstring,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=0 or
      (st.st_mode and Mode(0o022))!=0 or access(manager.cstring,X_OK)!=0:reject()
  var environment= @["PATH=__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin",
    "SYSTEMD_PAGER=cat","SYSTEMD_COLORS=0","SYSTEMD_URLIFY=0"]
  for key in ["HOME","USER","LOGNAME","XDG_RUNTIME_DIR","LANG","LC_ALL","TERM"]:
    if existsEnv(key):environment.add(key & "=" & getEnv(key))
  execExplicit(argv,environment)

when isMainModule:
  try:quit(main())
  except CatchableError:
    stderr.writeLine("network-sharing-control: managed request rejected")
    quit(1)
