# Native unprivileged navigation for the fixed managed rootless engine.
# The installed client continues to own transport and endpoint authorization.
import std/[json,os,posix,strutils,tables]
from std/unicode import validateUtf8,runes,toUTF8
import desktop_picker_runtime
const
  podman="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/podman"
  docker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/docker"
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  terminal="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"
  self="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-podman-menu"
  tty="__INSTALLER_PATH_DIR_DEV__/tty"
  socket="__INSTALLER_PATH_DIR_RUN__/podman-devops/podman.sock"
  cgroupParent="/system.slice/podman-devops.service"
  actions=["Containers","Images","Volumes","Networks","Pull image","Run image","Build image","Deploy Compose","Create volume","Create network","Engine info","Disk usage","Events","Close"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static int menu_lock(const char *path) {
    int dir=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),fd=-1,result=-1;
    struct stat s;
    if(dir<0)return -1;
    if(fstat(dir,&s)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700)goto done;
    fd=openat(dir,"labwc-podman-menu.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)goto done;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=getuid()||s.st_nlink!=1||(s.st_mode&07777)!=0600)goto done;
    if(flock(fd,LOCK_EX|LOCK_NB)){
        if(errno==EWOULDBLOCK)result=-2;
        goto done;
    }
    result=fd;fd=-1;
done:
    if(fd>=0)close(fd);
    close(dir);
    return result;
}
""".}
proc lockMenu(path:cstring):cint {.importc:"menu_lock",nodecl.}
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid container menu data")
proc check(status:int) =
  if status in [3,75,125] or status>=128 or dpOutcomeUnknown():quit(if status==0:125 else:status)
  if status!=0:raise newException(IOError,"engine command failed, status=" & $status)

proc safeText(value:string;limit=120):string =
  if validateUtf8(value) != -1:return "?"
  var count=0
  for r in value.runes:
    if count>=limit:break
    if dpControl(r) or int(r) in [0x2028,0x2029]:result.add('?')
    else:result.add(r.toUTF8())
    inc count

proc choose(prompt:string;rows:seq[string];entry=false):string =
  if rows.len>4096:invalid()
  var input=""
  for row in rows:
    if row.len==0 or row.len>4096 or safeText(row,4096)!=row:invalid()
    input.add(row & "\n")
  if input.len==0:input="\n"
  let ans=dpRun(@[picker,"menu","--dmenu","--prompt",prompt & "> "],input=input,inputMode=1,timeout=120000,limit=16384)
  if ans.status==1:return ""
  check(ans.status)
  result=ans.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if entry:
    if result.len>4096 or safeText(result,4096)!=result:invalid()
  elif result notin rows:return ""

proc message(value:string) =
  var rows:seq[string]
  for line in value.splitLines():
    if rows.len>=12:break
    if line.len>0:rows.add(safeText(line,220))
  if rows.len==0:rows.add("Done")
  discard choose("Containers",rows)
proc confirm(label:string):bool =
  choose("Confirm",@["Cancel",label])==label

proc execute(args:seq[string];timeout=45000):string =
  let ans=dpRun(@[podman] & args,timeout=timeout,limit=8*1024*1024)
  check(ans.status)
  ans.output
proc field(record:JsonNode;name:string):JsonNode =
  if record.kind==JObject:
    for key,v in record:
      if key.toLowerAscii()==name.toLowerAscii():return v
  newJNull()
proc str(value:JsonNode):string =
  if value.kind==JString:value.getStr() elif value.kind==JNull:"" else: $value
proc listLabel(value:JsonNode):string =
  if value.kind==JArray:
    var parts:seq[string]
    for v in value:
      if v.kind!=JString:invalid()
      parts.add(v.getStr())
    safeText(parts.join(", "))
  else:safeText(str(value))
proc records(args:seq[string]):seq[JsonNode] =
  let data=parseJson(execute(args & @["--format=json"]))
  if data.kind==JNull:return
  if data.kind!=JArray or data.len>4096:invalid()
  for row in data:
    if row.kind!=JObject:invalid()
    result.add(row)
proc identifier(record:JsonNode):string =
  result=str(field(record,"id"))
  if result.startsWith("sha256:"):result=result[7..^1]
  if not dpRegex("\\A[a-fA-F0-9]{12,64}\\z",result):invalid()
proc validName(value:string):bool =
  dpRegex("\\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\\z",value)

proc runTerminal(tool:string;args:seq[string]) =
  let ans=dpRun(@[terminal,"-e",self,"--terminal",tool] & args,inputMode=0,outputMode=0,limit=0,timeout=0)
  if ans.status in [3,75,125] or ans.status>=128:quit(ans.status)

proc addRow(mapping:var OrderedTable[string,string];label,id:string) =
  if mapping.hasKey(label) and mapping[label]!=id:invalid()
  mapping[label]=id
proc selectObject(mapping:OrderedTable[string,string];prompt:string):string =
  var rows:seq[string]
  for key in mapping.keys:rows.add(key)
  choose(prompt,rows)

proc containers() =
  var mapping=initOrderedTable[string,string]()
  for row in records(@["ps","--all","--no-trunc"]):
    let id=identifier(row)
    mapping.addRow(listLabel(field(row,"Names")) & " | " & safeText(str(field(row,"Status"))) & " | " & id[0..<12],id)
  if mapping.len==0:
    message("No containers in the devops engine. Use Run an image or Deploy Compose.")
    return
  let chosen=selectObject(mapping,"Container")
  if chosen.len==0:return
  let id=mapping[chosen]
  let action=choose(id[0..<12],@["Start","Stop","Restart","Pause","Unpause","Logs","Inspect","Stats","Shell","Remove"])
  case action
  of "Start","Stop","Restart","Pause","Unpause":
    var args= @[action.toLowerAscii()]
    if action in ["Stop","Restart"]:args.add(@["--time","20"])
    discard execute(args & @[id],60000)
    message(action & " succeeded: " & id[0..<12])
  of "Logs":runTerminal("podman",@["logs","--tail","200","--follow",id])
  of "Inspect":runTerminal("podman",@["inspect",id])
  of "Stats":runTerminal("podman",@["stats",id])
  of "Shell":runTerminal("podman",@["exec","-it",id,"/bin/sh"])
  of "Remove":
    if confirm("Remove container " & id[0..<12] & " (must be stopped)"):
      discard execute(@["rm",id])
      message("Container removed; named volumes were not deleted.")
  else:discard

proc objects(kind:string) =
  var mapping=initOrderedTable[string,string]()
  for row in records(if kind=="image": @["images","--no-trunc"] else: @[kind,"ls"]):
    if kind=="image":
      let id=identifier(row)
      var names=field(row,"RepoTags")
      if names.kind==JNull or (names.kind==JArray and names.len==0):names=field(row,"Names")
      let label=listLabel(names)
      mapping.addRow((if label.len==0:"<untagged>" else:label) & " | " & id[0..<12],id)
    else:
      let id=field(row,"Name")
      if id.kind!=JString or not validName(id.getStr()):invalid()
      mapping.addRow(id.getStr(),id.getStr())
  if mapping.len==0:
    message("No " & kind & " objects found.")
    return
  let chosen=selectObject(mapping,kind.capitalizeAscii())
  if chosen.len==0:return
  let id=mapping[chosen]
  case choose(safeText(chosen),@["Inspect","Remove"])
  of "Inspect":runTerminal("podman",@[kind,"inspect",id])
  of "Remove":
    if confirm("Remove " & kind & " " & safeText(id,80)):
      discard execute(@[kind,"rm",id])
      message(kind.capitalizeAscii() & " removed.")
  else:discard

proc imageName(prompt:string):string =
  result=choose(prompt,@[],true)
  if result.len>0 and (not dpRegex("\\A[A-Za-z0-9][A-Za-z0-9_./:@+-]*\\z",result) or '/' notin result):invalid()
proc pathEntry(prompt:string;directory:bool):string =
  var path=choose(prompt,@[],true)
  if path.len==0:return ""
  if path=="~":path=dpHome()
  elif path.startsWith("~/"):path=dpHome()/path[2..^1]
  elif not path.isAbsolute():path=getCurrentDir()/path
  result=dpReal(path)
  var m:DesktopMeta
  if result.len==0 or not dpMeta(result,m) or (m[2] and 0o170000'u64)!=(if directory:0o40000'u64 else:0o100000'u64):invalid()
proc interactive(action:string) =
  case action
  of "Pull image":
    let image=imageName("Qualified image")
    if image.len>0:runTerminal("podman",@["pull",image])
  of "Run image":
    let image=imageName("Qualified image")
    if image.len==0:return
    let name=choose("Container name",@[],true)
    if name.len==0:return
    if not validName(name):invalid()
    runTerminal("podman",@["run","--detach","--name",name,"--cgroup-parent=" & cgroupParent,"--restart=unless-stopped",image])
  of "Build image":
    let path=pathEntry("Build context directory",true)
    if path.len==0:return
    let tag=imageName("Image tag (localhost/myapp:dev)")
    if tag.len>0:runTerminal("podman",@["build","--tag",tag,path])
  of "Deploy Compose":
    let path=pathEntry("Compose file (shared bind mounts belong in __INSTALLER_PATH_DIR_POOL__/podman/workspace)",false)
    if path.len>0:runTerminal("docker",@["compose","--project-directory",parentDir(path),"--file",path,"up","--detach"])
  else:invalid()

proc terminalMain(args:seq[string]):int =
  if args.len<2 or args[0] notin ["podman","docker"]:return 1
  let exe=if args[0]=="podman":podman else:docker
  echo "Engine: rootless devops | socket: ",socket
  flushFile(stdout)
  let ans=dpRun(@[exe] & args[1..^1],inputMode=0,outputMode=0,limit=0,timeout=0)
  echo "\nCommand exited with status ",ans.status,"."
  if ans.status notin [125,129,130,143] and isatty(0)==1:
    discard dpTtyLine(tty,"Press Enter to close. ",512)
  ans.status

proc selfTest():int =
  if identifier(parseJson("{\"ID\":\"sha256:abcdef0123456789\"}"))!="abcdef0123456789":return 1
  if not validName("container-01") or validName("--bad"):return 1
  if safeText("line\nescape")!="line?escape":return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if getuid()==0 or getuid()!=geteuid():return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  if args.len>0:
    if args[0]=="--terminal":return terminalMain(args[1..^1])
    return 1
  let runtime=getEnv("XDG_RUNTIME_DIR")
  if not dpPrivateDir(runtime):return 1
  let lock=lockMenu(runtime.cstring)
  if lock == -2:return 0
  if lock<0:return 1
  defer:discard posix.close(lock)
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  while true:
    let action=choose("Rootless devops containers",@actions)
    try:
      case action
      of "", "Close":return 0
      of "Containers":containers()
      of "Images":objects("image")
      of "Volumes":objects("volume")
      of "Networks":objects("network")
      of "Pull image","Run image","Build image","Deploy Compose":interactive(action)
      of "Create volume","Create network":
        let kind=action.splitWhitespace()[1]
        let name=choose("New " & kind & " name",@[],true)
        if name.len>0:
          if not validName(name):invalid()
          discard execute(@[kind,"create",name])
          message("Created " & kind & ": " & name)
      of "Engine info":runTerminal("podman",@["info"])
      of "Disk usage":runTerminal("podman",@["system","df"])
      of "Events":runTerminal("podman",@["events"])
      else:invalid()
    except CatchableError:
      stderr.writeLine("container menu: operation failed")
      message("Operation failed.\nNo success was assumed. Check Engine info and the bootstrap service.")
try:quit(main())
except CatchableError:
  stderr.writeLine("container menu failed")
  quit(1)
