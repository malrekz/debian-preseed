## Strict shared configuration grammar for project-owned AI launchers.
## No shell evaluation, process discovery, or interpreter startup.
import std/[os,strutils,tables]
import native_trusted_paths

const
  WhisperKeys* = ["WHISPER_CLI","WHISPER_SERVER","WHISPER_SERVER_PORT",
    "WHISPER_MODEL","WHISPER_RUNTIME_THREADS","WHISPER_PERSISTENT_MEM"]
  LlamaKeys* = ["LLAMA_MODEL","LLAMA_CONTEXT_SIZE","LLAMA_BATCH_SIZE",
    "LLAMA_UBATCH_SIZE","LLAMA_THREADS","LLAMA_THREADS_BATCH",
    "LLAMA_GPU_LAYERS","LLAMA_KV_OFFLOAD","LLAMA_PARALLEL",
    "LLAMA_SERVER_HOST","LLAMA_SERVER_PORT"]
  systemAnchor = "__INSTALLER_PATH_DIR_USR__"
  WhisperConfig* = "__INSTALLER_PATH_DIR_ETC__/whisper/whisper.conf"
  LlamaConfig* = "__INSTALLER_PATH_DIR_ETC__/llama/llama.conf"

proc reject*(message:string) {.noreturn.} = raise newException(ValueError,message)

proc admittedAbsolutePath*(s:string):bool =
  if s.len notin 2..4096 or s[0]!='/' or s.endsWith("/"):return false
  for ch in s:
    if ord(ch)<32 or ord(ch)==127:return false
  for part in s[1..^1].split('/'):
    if part in ["",".",".."]:return false
  true

proc decimal*(s:string; minimum,maximum:int):int =
  if s.len notin 1..10 or minimum<0 or maximum<minimum:reject("invalid numeric configuration")
  for ch in s:
    if ch notin {'0'..'9'}:reject("invalid numeric configuration")
    let digit=ord(ch)-ord('0')
    if result>maximum div 10 or (result==maximum div 10 and digit>maximum mod 10):
      reject("configuration number out of range")
    result=result*10+digit
  if result<minimum:reject("configuration number out of range")

proc parseConfig*(raw:string; keys:openArray[string]):Table[string,string] =
  if raw.len notin 1..16384:reject("configuration size rejected")
  result=initTable[string,string]()
  for line0 in raw.splitLines():
    let line=line0.strip(leading=false,trailing=true,chars={'\r'})
    if line.len==0 or line.startsWith("#"):continue
    let eq=line.find('=')
    if eq<1 or eq==line.len-1:reject("invalid configuration record")
    let key=line[0..<eq]
    let value=line[eq+1..^1]
    if key notin keys or result.hasKey(key):reject("unexpected or repeated configuration key")
    for ch in value:
      if ord(ch)<32 or ord(ch)==127:reject("configuration control character")
    result[key]=value
  if result.len!=keys.len:reject("incomplete configuration")

proc loadConfig*(path:string; keys:openArray[string]; userOverride=false):Table[string,string] =
  if not admittedAbsolutePath(path):reject("invalid configuration location")
  var raw:string
  try:raw=readTrustedFile(systemAnchor,path,16384)
  except ValueError:
    if not userOverride:raise
    # Explicit user override only. The shared reader requires an owned,
    # non-linked, mode-0600 file and detects concurrent replacement.
    raw=readPrivateFile(path,16384)
  parseConfig(raw,keys)

proc whisperConfig*():Table[string,string] =
  let path=getEnv("WHISPER_CONFIG_FILE",WhisperConfig)
  result=loadConfig(path,WhisperKeys,path!=WhisperConfig)
  for key in ["WHISPER_CLI","WHISPER_SERVER","WHISPER_MODEL"]:
    let path=result[key]
    if not admittedAbsolutePath(path) or not fileExists(path) or symlinkExists(path):
      reject("Whisper file unavailable")
  if result["WHISPER_CLI"] in ["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/whisper-cli",
      "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-cli-default-model"]:
    reject("recursive Whisper launcher")
  discard decimal(result["WHISPER_SERVER_PORT"],1024,65535)
  if result["WHISPER_RUNTIME_THREADS"]!="auto":
    discard decimal(result["WHISPER_RUNTIME_THREADS"],1,256)
  if result["WHISPER_PERSISTENT_MEM"] notin ["0","1"]:reject("invalid persistent memory policy")

proc explicitModel*(args:openArray[string]):bool =
  for arg in args:
    if arg in ["-m","--model"] or arg.startsWith("-m=") or arg.startsWith("--model="):return true

proc configSelfTest*():bool =
  let valid=parseConfig("# comment\nX=12\nY=abc=def\n",["X","Y"])
  if valid["Y"]!="abc=def" or decimal(valid["X"],1,12)!=12:return false
  for raw in ["X=1\nX=2\n","X=1\nZ=3\n","X=1\n","X=1\nY=\n","X=1\nY=a\0b\n"]:
    var rejected=false
    try:discard parseConfig(raw,["X","Y"])
    except ValueError:rejected=true
    if not rejected:return false
  for raw in ["-1","12x","99999999999","0","13"]:
    var rejected=false
    try:discard decimal(raw,1,12)
    except ValueError:rejected=true
    if not rejected:return false
  admittedAbsolutePath("/a/b") and not admittedAbsolutePath("/a/../b") and
    not admittedAbsolutePath("/a//b") and explicitModel(["--model=x"]) and
    not explicitModel(["--model-name=x"])
