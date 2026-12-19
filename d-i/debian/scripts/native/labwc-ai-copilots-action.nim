## Native one-shot Copilots action owner. Existing terminal/menu protocol,
## fixed argv, shared settings/model admission and signal-aware child ownership.
import std/[algorithm,json,os,posix,strutils,tables,times,unicode,uri]
import ai_copilot_state,ai_model_catalog,ai_model_store,ai_action_contract,ai_runtime_config
import native_session_account,native_process,desktop_picker_runtime,whisper_state

# Use libc's architecture-specific open flags; Nim's POSIX bindings
# do not expose every Linux flag on all supported compiler versions.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const
  Bin="__INSTALLER_PATH_DIR_USR__/bin/"
  Libexec="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/"
  LocalBin="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/"
  CodexRoot="__INSTALLER_PATH_DIR_DATA__/codex"
  LlamaRoot="__INSTALLER_PATH_DIR_DATA__/llama"
  Pool="__INSTALLER_PATH_DIR_POOL__"
  Self=Libexec & "labwc-ai-copilots-action"
  Terminal=LocalBin & "labwc-terminal"
  RootInstaller=Libexec & "labwc-ai-model-install-root"
  WhisperCli=Libexec & "whisper-cli-default-model"
  AudioExtensions=[".flac",".m4a",".mp3",".ogg",".opus",".wav"]
  DownloadTimeout=15_600_000
  InferenceTimeout=1_800_000
  TranscriptBound=16*1024*1024

type Context=object
  account:DesktopAccount
  environment:seq[string]

proc invalid(message:string) {.noreturn.}=raise newException(ValueError,message)
proc safeText(value:string; maximum:int):string =
  if value.len notin 1..maximum or validateUtf8(value) != -1 or '\0' in value or '\r' in value or '\n' in value:
    invalid("invalid action text")
  value

proc admitContext():Context =
  result.account=discoverDesktopAccount()
  let account=result.account
  if getEnv("LABWC_SESSION_OWNER")!="desktop" or getEnv("XDG_SESSION_TYPE","wayland")!="wayland" or
      getEnv("XDG_RUNTIME_DIR")!=account.runtime:invalid("managed Wayland session required")
  account.assertSessionOpen()
  let display=getEnv("WAYLAND_DISPLAY")
  if display=="bus":invalid("invalid display")
  discard runtimeSocket(account,display)
  let bus=getEnv("DBUS_SESSION_BUS_ADDRESS")
  if bus.len>0:validateBusAddress(bus,runtimeSocket(account,"bus"))
  var term=getEnv("TERM","dumb")
  if not nameToken(term,128,{'.','_','+','-'}):term="dumb"
  result.environment= @["HOME=" & account.home,"USER=" & account.name,"LOGNAME=" & account.name,
    "PATH=" & applicationPath,"SHELL=/bin/zsh","TERM=" & term,"LANG=C.UTF-8","LC_ALL=C.UTF-8",
    "XDG_RUNTIME_DIR=" & account.runtime,"WAYLAND_DISPLAY=" & display,"XDG_SESSION_TYPE=wayland",
    "LABWC_SESSION_OWNER=desktop","DBUS_SESSION_BUS_ADDRESS=" & bus]
  let agent=getEnv("SSH_AUTH_SOCK")
  if admittedAbsolutePath(agent) and agent.startsWith(account.runtime & "/") and canonical(agent):
    var st:Stat
    if lstat(agent.cstring,st)==0 and S_ISSOCK(st.st_mode) and uint32(st.st_uid)==account.uid:
      result.environment.add("SSH_AUTH_SOCK=" & agent)

proc run(ctx:Context; argv:seq[string]; timeout=30000; inputMode=2; outputMode=0;
    input=""; limit=0; allowFailure=false):DesktopResult =
  ctx.account.assertSessionOpen()
  result=dpRun(argv,input=input,inputMode=inputMode,outputMode=outputMode,limit=limit,
    timeout=timeout,environment=ctx.environment,maxInput=if inputMode==1:TranscriptBound else:2*1024*1024)
  if dpOutcomeUnknown() or result.status==125:quit(125)
  let signal=dpCancel()
  if signal<0:quit(125)
  if signal>0:quit(128+int(signal))
  if result.status>=128:quit(result.status)
  if result.status!=0 and not allowFailure:
    if result.status in [3,75]:quit(result.status)
    invalid("command failed with status " & $result.status)

proc execute(ctx:Context; argv:seq[string]; extra:seq[string]= @[]) {.noreturn.} =
  ctx.account.assertSessionOpen()
  if dpSignalFd()>=0 and not dpRelease():quit(125)
  execExplicit(argv,ctx.environment & extra)

proc captured(ctx:Context; argv:seq[string]; maximum=1048576; allowFailure=false):string =
  run(ctx,argv,outputMode=1,limit=maximum,allowFailure=allowFailure).output

proc printLines(lines:openArray[string]) =
  for line in lines:stdout.writeLine(line)
proc printNodes(node:JsonNode) =
  for item in node:stdout.writeLine(item.getStr())
proc notify(ctx:Context; title,body:string) =
  discard dpRun(@[Bin & "notify-send","-a","AI & Copilots","-u","normal",title[0..<min(title.len,128)],
    body[0..<min(body.len,512)]],inputMode=2,outputMode=2,limit=0,quiet=true,timeout=3000,environment=ctx.environment)
  if dpOutcomeUnknown():quit(125)
  let signal=dpCancel()
  if signal<0:quit(125)
  if signal>0:quit(128+int(signal))

proc pause() =
  discard dpTtyLine("__INSTALLER_PATH_DIR_DEV__/tty","\nPress Enter to close...",65536)

proc project(ctx:Context; path:string):string =
  if not admittedAbsolutePath(path) or not canonical(path) or
      (path!=ctx.account.home and not path.startsWith(ctx.account.home & "/") and not path.startsWith(Pool & "/")):
    invalid("project must remain below HOME or managed pool")
  var st:Stat
  if lstat(path.cstring,st)!=0 or not S_ISDIR(st.st_mode) or uint32(st.st_uid)!=ctx.account.uid or
      (st.st_mode and Mode(0o022))!=0:invalid("unsafe project directory")
  path

proc currentProject(ctx:Context; doc:JsonNode):string =
  let selected=doc["codex"]["project"].getStr()
  project(ctx,if selected.len>0:selected else:ctx.account.home)

proc setValue(ctx:Context; family,key:string; value:JsonNode) =
  mutateSettings(ctx.account,proc(doc:JsonNode) = doc[family][key]=value)
  notify(ctx,family.capitalizeAscii() & " settings updated",key)

proc readDiagnostic(ctx:Context; path:string; maximum:int; allowUser=false):string =
  if not admittedAbsolutePath(path) or not canonical(path):invalid("unsafe diagnostic path")
  var st:Stat
  if lstat(path.cstring,st)!=0 or not S_ISREG(st.st_mode):invalid("diagnostic file unavailable")
  let owner=st.st_uid
  if owner!=Uid(0) and (not allowUser or uint32(owner)!=ctx.account.uid):invalid("unsafe diagnostic owner")
  if not dpRead(path,owner,maximum,result,exact=0,forbidden=0o022):invalid("diagnostic read rejected")
  if validateUtf8(result) != -1 or '\0' in result:invalid("diagnostic text rejected")

proc directoryNames(directory:string; maximum:int):seq[string] =
  if not dirExists(directory) or not canonical(directory):return
  var scanned=0
  for entry in walkDir(directory,relative=true):
    inc scanned
    if scanned>maximum:invalid("directory inventory exceeds bound")
    let name=entry.path
    if validateUtf8(name) == -1 and '\n' notin name and '\r' notin name and '\x1b' notin name:
      result.add(name)
  result.sort()

proc availablePaths(paths:openArray[string]) =
  for path in paths:
    stdout.writeLine(path & "  " & (if not symlinkExists(path) and (fileExists(path) or dirExists(path)):"available" else:"missing or unsafe"))

proc status(ctx:Context; unit:string) =
  stdout.write(captured(ctx,@[Bin & "systemctl","--user","status","--no-pager",unit],262144,true))

proc codexDiagnostic(ctx:Context; doc:JsonNode; kind:string) =
  let root=currentProject(ctx,doc)
  let codex=doc["codex"]
  case kind
  of "current-project":stdout.writeLine(root)
  of "git-status":stdout.write(captured(ctx,@[Bin & "git","-C",root,"status","--short","--branch"]))
  of "project-files":printLines(directoryNames(root,500))
  of "project-agents":
    for name in ["AGENTS.override.md","AGENTS.md"]:
      let path=root & "/" & name
      if fileExists(path) and not symlinkExists(path):
        stdout.writeLine("--- " & path & " ---")
        stdout.write(readDiagnostic(ctx,path,262144,true))
  of "recent-projects":printNodes(codex["recent_projects"])
  of "model-settings":
    stdout.writeLine("Model: " & (if codex["model"].getStr().len==0:"managed default" else:codex["model"].getStr()))
    stdout.writeLine("Reasoning effort: " & codex["reasoning"].getStr())
  of "skills":printLines(directoryNames(CodexRoot & "/usr/skills",500))
  of "codex-home":stdout.writeLine(CodexRoot & "/usr/home")
  of "memories":stdout.writeLine(CodexRoot & "/usr/home/memories")
  of "config-files":printLines(directoryNames("__INSTALLER_PATH_DIR_ETC__/codex",200))
  of "wrapper","health":availablePaths([CodexRoot & "/lib/codex",CodexRoot & "/share/bin/codex",CodexRoot & "/usr/home",CodexRoot & "/runtime",root])
  of "runtime-paths","session-storage":
    for relative in ["lib/codex","share/bin/codex","usr/home","usr/home/sessions","usr/home/archived_sessions","runtime","log","sqlite"]:
      stdout.writeLine(CodexRoot & "/" & relative)
  of "session-index":
    let lines=readDiagnostic(ctx,CodexRoot & "/usr/home/session_index.jsonl",1048576,true).splitLines()
    printLines(lines[max(0,lines.len-40)..<lines.len])
  of "recent-logs":
    for name in directoryNames(CodexRoot & "/log",200):
      if name.endsWith(".log"):stdout.writeLine(name)
  of "version","help":stdout.write(captured(ctx,@[CodexRoot & "/lib/codex","--" & kind]))
  else:invalid("unsupported Codex diagnostic")
  pause()

proc codexAction(ctx:Context; action:string; args:seq[string]) =
  let doc=settingsSnapshot(ctx.account)
  let settings=doc["codex"]
  case action
  of "codex-new-session","codex-resume-last","codex-resume-picker","codex-task":
    setCurrentDir(currentProject(ctx,doc))
    var command= @[CodexRoot & "/lib/codex"]
    if settings["model"].getStr().len>0:command.add(@["--model",settings["model"].getStr()])
    if settings["reasoning"].getStr()!="default":command.add(@["--config","model_reasoning_effort=" & settings["reasoning"].getStr()])
    case action
    of "codex-resume-last":command.add(@["resume","--last"])
    of "codex-resume-picker":command.add("resume")
    of "codex-task":command.add(@["--",safeText(args[0],16384)])
    else:discard
    execute(ctx,command)
  of "codex-set-project":
    let path=project(ctx,args[0])
    mutateSettings(ctx.account,proc(doc:JsonNode) =
      doc["codex"]["project"] = %path
      doc["codex"]["recent_projects"]=rememberUnique(doc["codex"]["recent_projects"],path,20))
    notify(ctx,"Codex project selected",path)
  of "codex-set-model":
    let value=safeText(args[0],128)
    setValue(ctx,"codex","model",%(if value=="default":"" else:value))
  of "codex-set-reasoning":setValue(ctx,"codex","reasoning",%(safeText(args[0],16)))
  of "codex-clear-recent-projects":setValue(ctx,"codex","recent_projects",newJArray())
  of "codex-open-project-terminal","codex-open-home-terminal":
    setCurrentDir(if action=="codex-open-project-terminal":currentProject(ctx,doc) else:CodexRoot & "/usr/home")
    execute(ctx,@[Terminal])
  of "codex-diagnostic":codexDiagnostic(ctx,doc,args[0])
  else:invalid("unsupported Codex action")

proc presetPrompt(preset:string):string =
  case preset
  of "coding":"Act as a careful coding assistant. Prefer correct, secure, maintainable changes."
  of "code-review":"Review code for correctness, regressions, maintainability, and missing tests."
  of "security-review":"Perform a defensive security review. Identify trust boundaries and concrete mitigations."
  of "deep-reasoning":"Reason step by step internally and provide a concise, evidence-based conclusion."
  of "concise-summary":"Summarize the material facts and next actions concisely."
  of "brainstorm":"Generate several practical options, compare tradeoffs, and recommend one."
  of "shell-safety":"Review shell code for quoting, injection, path, privilege, and destructive-operation risks."
  else:""

proc combinedPrompt(doc:JsonNode; prompt:string):string =
  let settings=doc["llama"]
  var parts:seq[string]
  for value in [settings["system_prompt"].getStr(),presetPrompt(settings["preset"].getStr())]:
    if value.len>0:parts.add(value)
  let history=settings["prompt_history"]
  if settingNumber(settings["persistent_memory"],1)==1 and history.len>0:
    var remembered:seq[string]
    for index in countdown(min(5,history.len)-1,0):remembered.add("- " & history[index]["prompt"].getStr())
    parts.add("Recent local prompts:\n" & remembered.join("\n"))
  if prompt.len>0:parts.add(prompt)
  result=parts.join("\n\n")
  if result.len>32768:invalid("combined prompt exceeds bound")

proc rememberModel(ctx:Context; kind:Family; model:string; key="active_model") =
  mutateSettings(ctx.account,proc(doc:JsonNode) =
    doc[familyName(kind)][key] = %model
    if kind==llamaFamily:
      doc["llama"]["recent_models"]=rememberUnique(doc["llama"]["recent_models"],model,20))

proc download(ctx:Context; kind:Family; args:seq[string]; catalog:bool) =
  var filename:string
  var command= @[Bin & "pkexec",RootInstaller]
  if catalog:
    let entry=catalogEntry(kind,args[0])
    filename=entry.localFilename
    stdout.writeLine(entry.displayName & " | " & entry.weights & " | " & $entry.fileMib & " MiB")
    stdout.writeLine("Pinned source: " & entry.repository & " at " & entry.revision)
    command.add(@["install-catalog",familyName(kind),entry.id])
  else:
    let request=InstallRequest(url:args[0],filename:args[1],digest:args[2],size:positive(args[3],MaxModelBytes))
    validateRequest(kind,request,endpoints())
    filename=request.filename
    command.add(@["install",familyName(kind)] & args)
  # pkexec retains terminal input for the existing authentication path.
  discard run(ctx,command,timeout=DownloadTimeout,inputMode=0)
  let model=validateModel(kind,modelDirectory(kind) & "/" & filename)
  rememberModel(ctx,kind,model)
  stdout.writeLine("Installed: " & model)
  if kind==whisperFamily:stdout.writeLine("Managed recording services retain the profile-configured default.")
  notify(ctx,familyName(kind).capitalizeAscii() & " model installed",filename)
  pause()

proc llamaDiagnostic(ctx:Context; doc:JsonNode; kind:string) =
  let settings=doc["llama"]
  case kind
  of "installed-models":printLines(installedModels(llamaFamily))
  of "favorites":printNodes(settings["favorite_models"])
  of "recent-models":printNodes(settings["recent_models"])
  of "memory-status":
    stdout.writeLine(if settingNumber(settings["persistent_memory"],1)==1:"Enabled" else:"Disabled")
    stdout.writeLine($settings["prompt_history"].len & " prompts retained locally")
  of "remembered-prompts","recent-chats":
    for entry in settings["prompt_history"]:stdout.writeLine(entry["prompt"].getStr())
  of "last-prompt":
    if settings["prompt_history"].len>0:stdout.writeLine(settings["prompt_history"][0]["prompt"].getStr())
  of "system-prompt":stdout.writeLine(settings["system_prompt"].getStr())
  of "active-preset":stdout.writeLine(settings["preset"].getStr())
  of "runtime","performance":
    for key in ["context","threads","batch","gpu_layers"]:
      let value=settingNumber(settings["runtime"][key],9999999)
      let overridden=if key=="gpu_layers":settingNumber(settings["runtime"]["gpu_layers_overridden"],1)==1 else:value!=0
      stdout.writeLine(key & ": " & (if overridden: $value else:"managed default"))
  of "active-model":stdout.writeLine(activeModel(llamaFamily,doc))
  of "version","help":stdout.write(captured(ctx,@[LlamaRoot & "/lib/llama","--" & kind]))
  of "server-help":stdout.write(captured(ctx,@[LlamaRoot & "/lib/llama","server","--help"]))
  of "server-status":status(ctx,"llama-server.service")
  of "server-config","server-endpoint":
    let config=loadConfig(LlamaConfig,LlamaKeys)
    if config["LLAMA_SERVER_HOST"]!="127.0.0.1":invalid("non-loopback server configuration")
    discard decimal(config["LLAMA_SERVER_PORT"],1,65535)
    stdout.writeLine("Endpoint: http://127.0.0.1:" & config["LLAMA_SERVER_PORT"])
    stdout.writeLine("User unit: llama-server.service (started on demand)")
  of "model-directories","download-directory":stdout.writeLine(modelDirectory(llamaFamily))
  of "storage-usage":
    var total:int64
    for model in installedModels(llamaFamily):
      let bytes=getFileSize(model)
      if bytes<0 or int64(bytes)>high(int64)-total:invalid("model storage size overflow")
      total+=int64(bytes)
      stdout.writeLine($bytes & " bytes  " & model)
    stdout.writeLine("Total: " & $total & " bytes")
  of "state-file":stdout.writeLine(settingsPath(ctx.account))
  of "wrapper-config":stdout.write(readDiagnostic(ctx,LlamaConfig,65536))
  of "health":availablePaths([LlamaRoot & "/lib/llama",LlamaRoot & "/bin/llama-cli",LlamaRoot & "/bin/llama-server",
    Libexec & "labwc-ai-llama-server",LlamaConfig,ctx.account.home & "/.config/systemd/user/llama-server.service",activeModel(llamaFamily,doc)])
  else:invalid("unsupported Llama diagnostic")
  pause()

proc llamaAction(ctx:Context; action:string; args:seq[string]) =
  let doc=settingsSnapshot(ctx.account)
  case action
  of "llama-ask","llama-new-chat","llama-resume-last-chat":
    var prompt=""
    if action=="llama-ask":prompt=safeText(args[0],16384)
    elif action=="llama-resume-last-chat":
      if doc["llama"]["prompt_history"].len==0:invalid("no remembered prompt")
      prompt=doc["llama"]["prompt_history"][0]["prompt"].getStr()
    let combined=combinedPrompt(doc,prompt)
    let model=activeModel(llamaFamily,doc)
    if action=="llama-ask":appendPrompt(ctx.account,prompt)
    var command= @[LlamaRoot & "/lib/llama","cli"]
    if combined.len>0:command.add(@["-i","-p",combined])
    execute(ctx,command,llamaOverrides(doc,model))
  of "llama-set-active-model","llama-set-default-model":
    let model=validateModel(llamaFamily,args[0])
    rememberModel(ctx,llamaFamily,model,if action=="llama-set-active-model":"active_model" else:"default_model")
    notify(ctx,"Llama model updated",extractFilename(model))
  of "llama-set-model-alias":
    if not nameToken(args[0],32):invalid("invalid model alias")
    let model=validateModel(llamaFamily,args[1])
    mutateSettings(ctx.account,proc(doc:JsonNode) = doc["llama"]["aliases"][args[0]] = %model)
    notify(ctx,"Llama model alias updated",args[0])
  of "llama-download-catalog-model","llama-download-model":download(ctx,llamaFamily,args,action.endsWith("catalog-model"))
  of "llama-open-model-search":
    let category=args[0]
    var query:string
    case category
    of "recommended":query="GGUF instruct"
    of "coding":query="coding GGUF"
    of "reasoning":query="reasoning GGUF"
    of "small-fast":query="small fast GGUF"
    of "vision":query="vision GGUF"
    of "embedding":query="embedding GGUF"
    of "recent":query="GGUF"
    of "search":
      if args.len!=2:invalid("missing search query")
      query=safeText(args[1],256)
    else:invalid("unsupported search category")
    if category!="search" and args.len!=1:invalid("unexpected search argument")
    let url=endpoints().web & "/models?library=gguf&sort=" & (if category=="recent":"modified" else:"trending") &
      "&search=" & encodeUrl(query,usePlus=false)
    discard run(ctx,@[Bin & "xdg-open",url])
  of "llama-favorite":
    if args[0] notin ["add","remove"]:invalid("invalid favorite mode")
    mutateSettings(ctx.account,proc(doc:JsonNode) =
      let model=activeModel(llamaFamily,doc)
      var favorites=newJArray()
      if args[0]=="add":favorites.add(%model)
      for item in doc["llama"]["favorite_models"]:
        if item.getStr()!=model and favorites.len<32:favorites.add(item)
      doc["llama"]["favorite_models"]=favorites)
    notify(ctx,"Llama favorites updated",args[0])
  of "llama-memory":
    case args[0]
    of "enable","disable":setValue(ctx,"llama","persistent_memory",%(ord(args[0]=="enable")))
    of "clear":setValue(ctx,"llama","prompt_history",newJArray())
    else:invalid("unsupported memory action")
  of "llama-clear-chat-history":setValue(ctx,"llama","prompt_history",newJArray())
  of "llama-set-system-prompt":setValue(ctx,"llama","system_prompt",%(if args[0]=="clear":"" else:safeText(args[0],8192)))
  of "llama-set-preset":setValue(ctx,"llama","preset",%(if args[0]=="clear":"" else:safeText(args[0],32)))
  of "llama-set-runtime":
    var bounds:(string,int,int)
    case args[0]
    of "context":bounds=("context",512,1048576)
    of "threads":bounds=("threads",1,256)
    of "batch":bounds=("batch",1,32768)
    of "gpu-layers":bounds=("gpu_layers",0,999)
    else:invalid("unsupported runtime setting")
    if args[1].len>7:invalid("runtime value exceeds bound")
    let value=decimal(args[1],bounds[1],bounds[2])
    mutateSettings(ctx.account,proc(doc:JsonNode) =
      doc["llama"]["runtime"][bounds[0]] = %value
      if bounds[0]=="gpu_layers":doc["llama"]["runtime"]["gpu_layers_overridden"] = %1)
    notify(ctx,"Llama runtime updated",args.join("="))
  of "llama-performance-preset":
    var values:(int,int,int)
    case args[0]
    of "balanced":values=(8192,4,256)
    of "low-memory":values=(4096,2,128)
    of "high-context":values=(32768,4,128)
    else:invalid("unsupported performance preset")
    setValue(ctx,"llama","runtime",%*{"context":values[0],"threads":values[1],"batch":values[2],"gpu_layers":0,"gpu_layers_overridden":1})
  of "llama-reset-runtime":setValue(ctx,"llama","runtime",defaultRuntime())
  of "llama-start-server","llama-stop-server":
    let operation=if action=="llama-start-server":"start" else:"stop"
    discard run(ctx,@[Bin & "systemctl","--user",operation,"llama-server.service"],timeout=120000)
    notify(ctx,"Llama server",operation)
  of "llama-prune-partials":
    discard run(ctx,@[Bin & "pkexec",RootInstaller,"prune","llama"],timeout=120000,inputMode=0)
    notify(ctx,"Llama storage cleanup","Verified partial downloads pruned")
  of "llama-model-info":
    if args[0] notin ["details","license","architecture","parameter-count","quantization","size","context-length","location"]:invalid("invalid model information field")
    let model=if args[1]=="active":activeModel(llamaFamily,doc) else:validateModel(llamaFamily,args[1])
    discard run(ctx,@[Libexec & "labwc-ai-model-info","--field",args[0],model])
    pause()
  of "llama-diagnostic":llamaDiagnostic(ctx,doc,args[0])
  else:invalid("unsupported Llama action")

proc whisperDirectory(ctx:Context; kind:string):string =
  if kind notin ["audio","transcribed"]:invalid("invalid Whisper directory")
  discard ensureDirectory(ctx.account,"Music/Whisper")
  ensureDirectory(ctx.account,"Music/Whisper/" & kind)

proc recentFiles(ctx:Context; kind:string; maximum:int):seq[string] =
  let directory=whisperDirectory(ctx,kind)
  var files:seq[tuple[mtime:int64,path:string]]
  var scanned=0
  for entry in walkDir(directory):
    inc scanned
    if scanned>100000:invalid("Whisper history scan bound")
    if entry.kind!=pcFile:continue
    let extension=splitFile(entry.path).ext.toLowerAscii()
    if (kind=="audio" and extension notin AudioExtensions) or (kind=="transcribed" and extension!=".txt"):continue
    var st:Stat
    if lstat(entry.path.cstring,st)==0 and S_ISREG(st.st_mode) and uint32(st.st_uid)==ctx.account.uid and
        (st.st_mode and Mode(0o022))==0:
      files.add((getLastModificationTime(entry.path).toUnix(),entry.path))
      if files.len>500:invalid("Whisper history exceeds entry bound")
  files.sort(proc(a,b:tuple[mtime:int64,path:string]):int =
    result=cmp(b.mtime,a.mtime)
    if result==0:result=cmp(a.path,b.path))
  for i in 0..<min(maximum,files.len):result.add(files[i].path)

proc latestFile(ctx:Context; kind:string):string =
  let files=recentFiles(ctx,kind,1)
  if files.len==0:invalid("no recent Whisper " & kind & " file")
  files[0]

proc audioFile(ctx:Context; path:string):string =
  if not admittedAbsolutePath(path) or not canonical(path) or not path.startsWith(ctx.account.home & "/") or
      splitFile(path).ext.toLowerAscii() notin AudioExtensions:invalid("invalid audio path")
  var st:Stat
  if lstat(path.cstring,st)!=0 or not S_ISREG(st.st_mode) or uint32(st.st_uid)!=ctx.account.uid or
      (st.st_mode and Mode(0o022))!=0 or st.st_size<=0 or int64(st.st_size)>2147483648'i64:
    invalid("unsafe audio file")
  path

proc normalizeTranscript(raw:string):string =
  var blank=false
  for line in raw.replace("\r\n","\n").replace("\r","\n").splitLines():
    let text=strutils.splitWhitespace(line).join(" ")
    if text.len==0:
      if result.len>0:blank=true
    else:
      if blank:result.add('\n')
      blank=false
      result.add(text & "\n")

proc transcribe(ctx:Context; requested:string; doc:JsonNode) =
  let audio=audioFile(ctx,requested)
  let settings=doc["whisper"]
  let directory=whisperDirectory(ctx,"transcribed")
  var stem=""
  for ch in splitFile(audio).name:
    if stem.len>=48:break
    stem.add(if ch in {'a'..'z','A'..'Z','0'..'9','.','_','-'}:ch else:'_')
  if stem.len==0:stem="audio"
  let base=directory & "/" & stem & "-launcher-" & now().format("yyyyMMdd-HHmmss") & "-" & $getpid()
  let transcript=base & ".txt"
  let fd=posix.open(transcript.cstring,O_WRONLY or O_CREAT or O_EXCL or linuxOpenNoFollow or O_CLOEXEC,Mode(0o600))
  if fd<0:raiseOSError(osLastError())
  if posix.close(fd)!=0:raiseOSError(osLastError())
  var command= @[WhisperCli,"--model",activeModel(whisperFamily,doc),"-f",audio,"-otxt","-of",base]
  let language=settings["language"].getStr()
  if language!="auto":command.add(@["-l",language])
  discard run(ctx,command,timeout=InferenceTimeout)
  var text=readDiagnostic(ctx,transcript,TranscriptBound,true)
  if settings["post_processing"].getStr()=="normalize":
    text=normalizeTranscript(text)
    if not dpAtomic(transcript,directory & "/.transcript.",text):invalid("transcript publication failed")
  let output=settings["output"].getStr()
  if output in ["clipboard","both"]:
    discard run(ctx,@[Bin & "wl-copy"],inputMode=1,input=text,outputMode=2,timeout=10000)
  if output=="clipboard":
    removeFile(transcript)
    stdout.writeLine("Transcript copied to the Wayland clipboard.")
  else:stdout.writeLine("Saved transcript: " & transcript)
  pause()

proc whisperDiagnostic(ctx:Context; doc:JsonNode; kind:string) =
  let settings=doc["whisper"]
  case kind
  of "recording-status":status(ctx,"whisper-record.service")
  of "latest-recording":stdout.writeLine(latestFile(ctx,"audio"))
  of "latest-transcript":
    let path=latestFile(ctx,"transcribed")
    stdout.writeLine(path)
    stdout.write(readDiagnostic(ctx,path,TranscriptBound,true))
  of "transcription-status":status(ctx,"whisper-transcribe.service")
  of "server-status":status(ctx,"whisper-server.service")
  of "language","output-mode","post-processing":
    stdout.writeLine(settings[(if kind=="output-mode":"output" elif kind=="post-processing":"post_processing" else:"language")].getStr())
  of "model","model-location":stdout.writeLine(activeModel(whisperFamily,doc))
  of "installed-models":printLines(installedModels(whisperFamily))
  of "model-size":stdout.writeLine($getFileSize(activeModel(whisperFamily,doc)) & " bytes")
  of "model-health":stdout.writeLine(activeModel(whisperFamily,doc) & " passed managed file admission")
  of "config":
    stdout.write(readDiagnostic(ctx,WhisperConfig,65536))
    for key in ["language","output","post_processing"]:stdout.writeLine(key & ": " & settings[key].getStr())
    stdout.writeLine("Launcher model: " & activeModel(whisperFamily,doc))
    stdout.writeLine("Managed service default: " & validateModel(whisperFamily,loadConfig(WhisperConfig,WhisperKeys)["WHISPER_MODEL"]))
  of "recent-recordings":printLines(recentFiles(ctx,"audio",25))
  of "recent-transcripts":printLines(recentFiles(ctx,"transcribed",25))
  of "pipewire":stdout.write(captured(ctx,@[Bin & "wpctl","status"]))
  of "default-source":stdout.write(captured(ctx,@[Bin & "wpctl","get-volume","@DEFAULT_AUDIO_SOURCE@"],262144))
  of "services":
    for unit in ["whisper-record.service","whisper-transcribe.service","whisper-server.service","wayscriber.service"]:
      let response=run(ctx,@[Bin & "systemctl","--user","--quiet","is-active",unit],allowFailure=true)
      stdout.writeLine(unit & ": " & (if response.status==0:"active" else:"inactive"))
  of "logs":stdout.write(captured(ctx,@[Bin & "journalctl","--user","--no-pager","-n","100","-u","whisper-record.service","-u","whisper-transcribe.service","-u","whisper-server.service"]))
  of "help":stdout.write(captured(ctx,@[WhisperCli,"--help"]))
  of "health":availablePaths([Libexec & "whisper-record-toggle",WhisperCli,LocalBin & "labwc-wayscriber-toggle",
    WhisperConfig,activeModel(whisperFamily,doc),validateModel(whisperFamily,loadConfig(WhisperConfig,WhisperKeys)["WHISPER_MODEL"])])
  else:invalid("unsupported Whisper diagnostic")
  pause()

proc whisperAction(ctx:Context; action:string; args:seq[string]) =
  let doc=settingsSnapshot(ctx.account)
  case action
  of "whisper-control":
    if args[0] notin ["start","stop","toggle"]:invalid("invalid recording control")
    discard run(ctx,@[Libexec & "whisper-record-toggle",args[0]])
  of "whisper-dictation":
    if args[0]!="toggle":invalid("invalid dictation control")
    discard run(ctx,@[LocalBin & "labwc-wayscriber-toggle"])
  of "whisper-transcribe-file":transcribe(ctx,args[0],doc)
  of "whisper-transcribe-last":transcribe(ctx,latestFile(ctx,"audio"),doc)
  of "whisper-set-active-model":rememberModel(ctx,whisperFamily,validateModel(whisperFamily,args[0]))
  of "whisper-download-catalog-model","whisper-download-model":download(ctx,whisperFamily,args,action.endsWith("catalog-model"))
  of "whisper-prune-partials":
    discard run(ctx,@[Bin & "pkexec",RootInstaller,"prune","whisper"],timeout=120000,inputMode=0)
    notify(ctx,"Whisper storage cleanup","Verified partial downloads pruned")
  of "whisper-set-language":setValue(ctx,"whisper","language",%(safeText(args[0],8)))
  of "whisper-set-output":setValue(ctx,"whisper","output",%(safeText(args[0],16)))
  of "whisper-set-post-processing":setValue(ctx,"whisper","post_processing",%(safeText(args[0],16)))
  of "whisper-open":
    case args[0]
    of "recording-folder":discard run(ctx,@[Bin & "xdg-open",whisperDirectory(ctx,"audio")])
    of "transcript-folder":discard run(ctx,@[Bin & "xdg-open",whisperDirectory(ctx,"transcribed")])
    of "audio-control":discard run(ctx,@["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app","--internal-generic","wayland","auto","--",Bin & "pavucontrol"])
    else:invalid("unsupported Whisper open target")
  of "whisper-audio":
    var value:string
    case args[0]
    of "toggle-mute":value="toggle"
    of "mute":value="1"
    of "unmute":value="0"
    else:invalid("invalid microphone control")
    discard run(ctx,@[Bin & "wpctl","set-mute","@DEFAULT_AUDIO_SOURCE@",value])
    notify(ctx,"Microphone","Mute state changed")
  of "whisper-diagnostic":whisperDiagnostic(ctx,doc,args[0])
  else:invalid("unsupported Whisper action")

proc selfTest():bool =
  if not settingsSelfTest() or not catalogSelfTest() or not configSelfTest() or not storeSelfTest():return false
  if not validAction("llama-set-runtime",@["threads","4"]) or validAction("llama-set-runtime",@["threads"]) or
      validAction("unknown",@[]) or validAction("codex-task",@["bad\0argument"]):return false
  if normalizeTranscript("  one\t two\r\n\r\n\r\nthree  \n")!="one two\n\nthree\n":return false
  combinedPrompt(defaultSettings(),"hello")=="hello"

proc main():int =
  let argv=commandLineParams()
  if argv == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if argv == @["--installer-invalid-argument"]:return 64
  if argv == @["--help"]:
    stderr.writeLine("usage: labwc-ai-copilots-action [--run] <action> [arguments...]")
    return 0
  if argv.len==0:return 64
  let ctx=admitContext()
  discard umask(Mode(0o077))
  case argv[0]
  of "--list-models","--list-favorite-models","--list-whisper-models":
    if argv.len!=1:return 64
    if argv[0]=="--list-favorite-models":printLines(favoriteModels(settingsSnapshot(ctx.account)))
    else:printLines(installedModels(if argv[0]=="--list-models":llamaFamily else:whisperFamily))
  of "--list-model-names","--resolve-model-name":
    let resolve=argv[0]=="--resolve-model-name"
    if argv.len!=(if resolve:3 else:2):return 64
    let favorite=argv[1]=="llama-favorite"
    let kind=family(if favorite:"llama" else:argv[1])
    let doc=if favorite:settingsSnapshot(ctx.account) else:defaultSettings()
    if resolve:stdout.writeLine(resolveName(kind,argv[2],doc,favorite))
    else:
      let models=if favorite:favoriteModels(doc) else:installedModels(kind)
      for model in models:stdout.writeLine(extractFilename(model))
  of "--list-download-models","--resolve-download-model":
    let resolve=argv[0]=="--resolve-download-model"
    if argv.len!=(if resolve:3 else:2):return 64
    let kind=family(argv[1])
    if resolve:stdout.writeLine(resolveDisplay(kind,argv[2]))
    else:printLines(catalogRows(kind))
  else:
    let terminal=argv[0]=="--run"
    let index=ord(terminal)
    if argv.len<=index:return 64
    let action=argv[index]
    let args=argv[index+1..<argv.len]
    if not validAction(action,args):return 64
    if not terminal and action in TerminalActions:execute(ctx,@[Terminal,"-e",Self,"--run",action] & args)
    if action.startsWith("codex-"):codexAction(ctx,action,args)
    elif action.startsWith("llama-"):llamaAction(ctx,action,args)
    elif action.startsWith("whisper-"):whisperAction(ctx,action,args)
    else:return 64
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("labwc-ai-copilots-action: " & error.msg)
  quit(1)
