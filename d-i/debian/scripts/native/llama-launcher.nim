## Native Llama launcher. Keep the public CLI and coordinator exec chain,
## without a shell parser, metadata subprocesses or an intermediate owner.
import std/[os,posix,strutils,tables]
import ai_runtime_config,native_process

const
  RuntimeRoot = "__INSTALLER_PATH_DIR_DATA__/llama"
  ConfigDir = "__INSTALLER_PATH_DIR_ETC__/llama"
  PoolRoot = "__INSTALLER_PATH_DIR_POOL__"
  Coordinator = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/llama-whisper-coordinate"
  NumericFields = [
    ("LLAMA_CONTEXT_SIZE","LLAMA_ARG_CTX_SIZE",512,1048576),
    ("LLAMA_BATCH_SIZE","LLAMA_ARG_BATCH",1,32768),
    ("LLAMA_UBATCH_SIZE","LLAMA_ARG_UBATCH",1,32768),
    ("LLAMA_THREADS","LLAMA_ARG_THREADS",1,256),
    ("LLAMA_THREADS_BATCH","LLAMA_ARG_THREADS_BATCH",1,256),
    ("LLAMA_GPU_LAYERS","LLAMA_ARG_N_GPU_LAYERS",0,999),
    ("LLAMA_KV_OFFLOAD","LLAMA_ARG_KV_OFFLOAD",0,1),
    ("LLAMA_PARALLEL","LLAMA_ARG_N_PARALLEL",1,128)]

proc requireRoot(path:string; directory:bool; mode:Mode) =
  var info:Stat
  if lstat(path.cstring,info)!=0 or
      (if directory: not S_ISDIR(info.st_mode) else: not S_ISREG(info.st_mode)) or
      info.st_uid!=Uid(0) or info.st_gid!=Gid(0) or
      (info.st_mode and Mode(0o7777))!=mode:
    reject("unsafe managed Llama file or directory: " & path)

proc validateConfig(config:Table[string,string]) =
  let model=config["LLAMA_MODEL"]
  if not admittedAbsolutePath(model) or not model.startsWith(PoolRoot & "/") or ".." in model:
    reject("invalid default Llama model path")
  for ch in model:
    if ch notin {'A'..'Z','a'..'z','0'..'9','.','_','/','@','%',':','+',',','-'}:
      reject("unsupported model path character")
  for (key,_,minimum,maximum) in NumericFields:
    discard decimal(config[key],minimum,maximum)
  if decimal(config["LLAMA_UBATCH_SIZE"],1,32768)>decimal(config["LLAMA_BATCH_SIZE"],1,32768):
    reject("Llama microbatch exceeds batch")
  if config["LLAMA_SERVER_HOST"]!="127.0.0.1":reject("non-loopback Llama host")
  discard decimal(config["LLAMA_SERVER_PORT"],1,65535)

proc invocation(args:seq[string]; batchThreads:string):tuple[binary:string,args:seq[string],server:bool] =
  result.server=args.len>0 and args[0]=="server"
  result.binary=RuntimeRoot & "/bin/" & (if result.server:"llama-server" else:"llama-cli")
  let first=if args.len>0 and args[0] in ["server","cli"]:1 else:0
  result.args=args[first..<args.len]
  for arg in result.args:
    if arg in ["-tb","--threads-batch","--threads_batch"] or
        arg.startsWith("-tb=") or arg.startsWith("--threads-batch=") or arg.startsWith("--threads_batch="):
      return
  result.args= @["--threads-batch",batchThreads] & result.args

proc selfTest():bool =
  if not configSelfTest():return false
  let cfg=parseConfig("LLAMA_MODEL=" & PoolRoot & "/cache/llama/models/test.gguf\n" &
    "LLAMA_CONTEXT_SIZE=4096\nLLAMA_BATCH_SIZE=512\nLLAMA_UBATCH_SIZE=128\n" &
    "LLAMA_THREADS=8\nLLAMA_THREADS_BATCH=4\nLLAMA_GPU_LAYERS=0\n" &
    "LLAMA_KV_OFFLOAD=1\nLLAMA_PARALLEL=1\nLLAMA_SERVER_HOST=127.0.0.1\nLLAMA_SERVER_PORT=8080\n",LlamaKeys)
  validateConfig(cfg)
  var bad=cfg
  bad["LLAMA_UBATCH_SIZE"]="513"
  var rejected=false
  try:validateConfig(bad)
  except ValueError:rejected=true
  if not rejected:return false
  let cli=invocation(@["cli","--prompt","a b"],"4")
  let server=invocation(@["server","--threads-batch=7"],"4")
  let defaultCli=invocation(@[],"4")
  not cli.server and cli.binary.endsWith("/llama-cli") and
    cli.args == @["--threads-batch","4","--prompt","a b"] and
    server.server and server.binary.endsWith("/llama-server") and
    server.args == @["--threads-batch=7"] and defaultCli.args == @["--threads-batch","4"]

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if args == @["--installer-invalid-argument"]:return 64
  requireRoot(ConfigDir,true,Mode(0o755))
  requireRoot(LlamaConfig,false,Mode(0o644))
  let config=loadConfig(LlamaConfig,LlamaKeys)
  validateConfig(config)
  for directory in [RuntimeRoot,RuntimeRoot & "/lib",RuntimeRoot & "/share",RuntimeRoot & "/bin"]:
    requireRoot(directory,true,Mode(0o755))
  if getEnv("LLAMA_ARG_MODEL").len==0:putEnv("LLAMA_ARG_MODEL",config["LLAMA_MODEL"])
  for (key,variable,_,_) in NumericFields:
    if getEnv(variable).len==0:putEnv(variable,config[key])
  let call=invocation(args,getEnv("LLAMA_ARG_THREADS_BATCH"))
  requireRoot(call.binary,false,Mode(0o755))
  requireRoot(Coordinator,false,Mode(0o755))
  if call.server:
    putEnv("LLAMA_ARG_HOST",config["LLAMA_SERVER_HOST"])
    putEnv("LLAMA_ARG_PORT",config["LLAMA_SERVER_PORT"])
  execInherited(@[Coordinator,"run",call.binary] & call.args)

try:quit(main())
except CatchableError as error:
  stderr.writeLine("llama: " & error.msg)
  quit(1)
