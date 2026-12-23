# Native terminal navigation; fixed action worker and literal authored catalog.
import std/[algorithm,json,os,posix,sets,strutils,unicode]
import desktop_picker_runtime
import ai_menu_contract
const
  self="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-ai-copilots"
  terminal="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-ai-copilots-action"
  fzf="__INSTALLER_PATH_DIR_USR__/bin/fzf"
  tty="__INSTALLER_PATH_DIR_DEV__/tty"
  custom="★ Custom Hugging Face URL…"
  back="← Back"
  maxBytes=1024*1024

proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid AI & Copilots selection")
proc safeRow(row:string):bool =
  if row.len==0 or row.len>maxBytes or validateUtf8(row) != -1:return false
  for r in row.runes:
    if (dpControl(r) and int(r)!=9) or int(r) in [0x2028,0x2029]:return false
  true
proc strings(value:JsonNode):seq[string] =
  if value.kind!=JArray:invalid()
  for item in value:
    if item.kind!=JString:invalid()
    result.add(item.getStr())
proc labels(value:JsonNode):seq[string] =
  if value.kind!=JObject:invalid()
  for name in value.keys:result.add(name)

proc selectRows(prompt:string;rows:seq[string];headers=0):string =
  if rows.len>8192 or headers<0 or headers>rows.len:invalid()
  if rows.len<=headers:return ""
  for i,row in rows:
    if (i>=headers and not safeRow(row)) or '\0' in row or '\x1b' in row or '\r' in row or '\n' in row:invalid()
  let input=rows.join("\n") & "\n"
  if input.len>maxBytes:invalid()
  var term=getEnv("TERM","xterm-256color")
  if not dpRegex("^[A-Za-z0-9._+\\-]+$",term):term="xterm-256color"
  let env = @["PATH=__INSTALLER_PATH_DIR_USR__/bin:/bin","HOME=" & getEnv("HOME"),
               "TERM=" & term,"LANG=" & getEnv("LANG","C.UTF-8"),
               "LC_ALL=" & getEnv("LC_ALL","C.UTF-8")]
  let answer=dpRun(@[fzf,"--height=100%","--layout=reverse","--border","--cycle",
                      "--no-multi","--no-sort","--no-ansi","--bind=esc:abort,ctrl-c:abort,alt-left:abort",
                      "--header-lines=" & $headers,"--prompt=" & prompt & "> "],
                   input=input,inputMode=1,limit=maxBytes,environment=env)
  if answer.status in [1,130] and dpCancel()==0:return ""
  if answer.status!=0:quit(answer.status)
  result=answer.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if result notin rows[headers..^1]:invalid()

proc chooseText(prompt,suggestion:string):string =
  let response=dpTtyLine(tty,"\n" & prompt & "\n" &
    (if suggestion.len>0:"Suggestion: " & suggestion & "\n" else:"") & "> ",65536)
  if response.status==1:return ""
  if response.status!=0:quit(response.status)
  if validateUtf8(response.output) != -1 or '\0' in response.output or runeLen(response.output)>16384:
    stderr.writeLine("Input exceeds the character limit or contains invalid text.")
    return ""
  response.output

proc message(prompt,body:string) =
  let response=dpTtyLine(tty,"\n" & prompt & "\n" & body & "\n\nPress Enter to continue...",65536)
  if response.status!=0 and response.status!=1:quit(response.status)

proc runAction(args:seq[string]) =
  if args.len==0:invalid()
  let response=dpRun(@[worker,"--run"] & args,inputMode=0,outputMode=0,limit=0)
  if response.status in [3,75,125] or dpCancel()!=0:quit(response.status)
  if response.status!=0:stderr.writeLine("AI & Copilots action failed: ",args[0]," status=",response.status)

proc query(args:seq[string]):seq[string] =
  let response=dpRun(@[worker] & args,timeout=30000,limit=maxBytes)
  if dpCancel()!=0 or dpOutcomeUnknown():quit(response.status)
  if response.status!=0:return @[]
  if validateUtf8(response.output) != -1:invalid()
  result=response.output.splitLines()
  if result.len>0 and result[^1].len==0:result.setLen(result.len-1)
  if result.len>8192:invalid()
  for row in result:
    if '\0' in row or '\r' in row or '\x1b' in row:invalid()

proc chooseModel(family:string):string =
  var source,title,empty:string
  case family
  of "model":source="llama";title="Llama model";empty="No validated GGUF models are installed"
  of "favorite_model":source="llama-favorite";title="Favorite model";empty="No validated favorite GGUF models are recorded"
  of "whisper_model":source="whisper";title="Whisper model";empty="No validated Whisper models are installed"
  else:invalid()
  let names=query(@["--list-model-names",source])
  if names.len==0:message(title,empty);return ""
  let name=selectRows(title,names)
  if name.len==0:return ""
  let resolved=query(@["--resolve-model-name",source,name])
  if resolved.len==1:result=resolved[0]

proc discover(home:string;audio:bool):seq[string] =
  let roots=if audio: @[home/"Downloads",home/"Music",home/"Music/Whisper/audio"] else: @[home/"Workspace",home/"Projects",home/"src"]
  let deadline=dpNow()+2000000000'i64
  var found=initHashSet[string]()
  var visited=initHashSet[(uint64,uint64)]()
  if not audio and safeRow(home):found.incl(home)
  var scanned,dirs:int
  for root in roots:
    var rootMeta:DesktopMeta
    if not dpMeta(root,rootMeta) or (rootMeta[2] and 0o170000'u64)!=0o40000'u64:continue
    var stack = @[(root,1)]
    while stack.len>0 and found.len<200 and scanned<8192 and dirs<256 and dpNow()<deadline:
      if dpCancel()!=0:break
      let (directory,depth)=stack.pop()
      var m:DesktopMeta
      if not dpMeta(directory,m) or (m[2] and 0o170000'u64)!=0o40000'u64 or
         m[0]!=rootMeta[0] or (m[0],m[1]) in visited:continue
      visited.incl((m[0],m[1]));inc dirs
      try:
        for entry in walkDir(directory):
          let path = entry.path
          if scanned>=8192 or found.len>=200 or dpNow()>=deadline or dpCancel()!=0:break
          inc scanned
          if path.len>4096 or not safeRow(path) or extractFilename(path)==".git":continue
          var child:DesktopMeta
          if not dpMeta(path,child) or child[0]!=rootMeta[0]:continue
          let mode=child[2] and 0o170000'u64
          if mode==0o40000'u64:
            if not audio:found.incl(path)
            if depth<(if audio:3 else:2) and stack.len+dirs<256:stack.add((path,depth+1))
          elif audio and mode==0o100000'u64 and child[6]<=2147483648'u64 and
               splitFile(path).ext.toLowerAscii() in [".flac",".m4a",".mp3",".ogg",".opus",".wav"]:found.incl(path)
      except OSError:discard
  for path in found:result.add(path)
  result.sort()

proc download(family:string) =
  if family notin ["llama","whisper"]:invalid()
  let title=if family=="llama":"Download Llama model" else:"Download Whisper model"
  let rows=query(@["--list-download-models",family])
  if rows.len==1:invalid()
  let row=selectRows(title,rows & @[custom],if rows.len>0:2 else:0)
  if row.len==0:return
  if row!=custom:
    let resolved=query(@["--resolve-download-model",family,row])
    if resolved.len==1:runAction(@[family & "-download-catalog-model",resolved[0]])
    return
  var prompts:seq[(string,string)]
  var expected:string
  if family=="llama":
    prompts = @[("GGUF HTTPS URL","Enter HTTPS model URL"),("GGUF file name","model-name.Q4_K_M.gguf")]
    expected="1000000000"
  else:
    prompts = @[("Whisper model HTTPS URL","Enter Hugging Face HTTPS model URL"),("Whisper model file name","ggml-small.en-q8_0.bin")]
    expected="500000000"
  prompts.add(("Expected SHA-256","Enter 64 lowercase hex characters"))
  prompts.add(("Expected byte count",expected))
  var args = @[family & "-download-model"]
  for (prompt,suggestion) in prompts:
    let value=chooseText(prompt,suggestion)
    if value.len==0:return
    args.add(value)
  runAction(args)

proc openMenu(catalog:JsonNode;name,home:string;depth:int)
proc dispatch(catalog:JsonNode;route:seq[string];home:string;depth:int) =
  if route.len==0:invalid()
  case route[0]
  of "run":runAction(route[1..^1])
  of "menu":openMenu(catalog,route[1],home,depth+1)
  of "prompt":
    let value=chooseText(route[2],"Describe the requested work")
    if value.len>0:runAction(@["codex-task",route[1] & value])
  of "text":
    let value=chooseText(route[1],route[2])
    if value.len>0:runAction(route[3..^1] & @[value])
  of "home":runAction(@["codex-set-project",home])
  of "effort":
    let value=selectRows("Codex reasoning effort",@["low","medium","high","xhigh","default"])
    if value.len>0:runAction(@["codex-set-reasoning",value])
  of "choose":
    let value=if route[1]=="project":selectRows("Codex project",discover(home,false)) else:chooseModel(route[1])
    if value.len>0:runAction(@[route[2],value])
  of "download":download(route[1])
  of "info":
    let value=chooseModel("model")
    if value.len>0:runAction(@["llama-model-info",route[1],value])
  of "alias":
    let value=chooseModel("model")
    if value.len>0:
      let alias=chooseText("Model alias","coding")
      if alias.len>0:runAction(@["llama-set-model-alias",alias,value])
  of "audio":
    let value=selectRows("Audio file",discover(home,true))
    if value.len>0:runAction(@["whisper-transcribe-file",value])
  else:invalid()

proc openMenu(catalog:JsonNode;name,home:string;depth:int) =
  if depth>16 or not catalog.hasKey(name):invalid()
  let node=catalog[name]
  let title=node[0].getStr()
  let actions=node[1]
  let exitRow=if name=="root":"Exit" else:back
  let rows=labels(actions) & @[exitRow]
  while true:
    let choice=selectRows(title,rows)
    if choice in ["",exitRow]:return
    dispatch(catalog,strings(actions[choice]),home,depth)

proc selfTest(catalog:JsonNode):int =
  if not catalog.hasKey("root") or catalog.len<20:return 1
  for name,node in catalog:
    if node.kind!=JArray or node.len!=2 or node[0].kind!=JString or node[1].kind!=JObject:return 1
    for label,route in node[1]:
      if not safeRow(label):return 1
      let args=strings(route)
      if args.len<1:return 1
      if args[0]=="menu" and (args.len!=2 or not catalog.hasKey(args[1])):return 1
  0

proc main():int =
  let args=commandLineParams()
  if args.len>0 and args != @["--terminal"] and args != @["--installer-self-test"] and
      args != @["--installer-catalog"] and not (args.len==2 and args[0]=="--catalog"):return 1
  let catalog=parseJson(aiCatalog)
  if args == @["--installer-self-test"]:return selfTest(catalog)
  if args == @["--installer-catalog"]:echo aiCatalog;return 0
  if args.len==2:
    if not catalog.hasKey(args[1]):return 1
    echo labels(catalog[args[1]][1]).join("\n")
    return 0
  if getuid()==0 or geteuid()!=getuid():return 1
  let home=getEnv("HOME")
  if not home.isAbsolute():return 1
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  if closeRange(3,high(cuint),0)!=0:return 125
  if args.len==0:
    if not dpExecutable(terminal):return 1
    let argv=allocCStringArray(@[terminal,"-e",self,"--terminal"])
    defer:deallocCStringArray(argv)
    discard execv(terminal.cstring,argv)
    return 1
  if not dpExecutable(worker) or posix.access(fzf.cstring,X_OK)!=0:return 1
  if dpInit()!=0:return 125
  openMenu(catalog,"root",home,0)
  0

try:quit(main())
except CatchableError:
  stderr.writeLine("AI & Copilots menu failed")
  quit(1)
