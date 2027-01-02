## Fixed native Llama/Whisper memory admission and recovery owner.
## The guard is activated by a durable pending-state path and exits when
## settled. Kernel lease and pidfd waits replace the former idle polling.
import std/[json,os,strutils,sets,tables]
import posix
import ai_gguf,ai_coord_state,child_runner,native_process

const
  LlamaRoot="__INSTALLER_PATH_DIR_DATA__/llama/bin/"
  Systemctl="__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  NvidiaSmi="__INSTALLER_PATH_DIR_USR__/bin/nvidia-smi"
  Whisper="whisper-server.service"
  Guard="llama-whisper-guard.service"
  GuardPath="llama-whisper-guard.path"
  MiB=1048576'u64

type
  ResourceOptions=object
    model,context,layers,kvOffload:string
    cpuOnly:bool
  WhisperStatus=object
    active:string
    pid:int

proc capture(argv:seq[string]; timeout=10000):string =
  let runtime="__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid()
  let env= @["PATH=__INSTALLER_PATH_DIR_USR__/bin:/bin","LANG=C","LC_ALL=C","XDG_RUNTIME_DIR=" & runtime]
  let response=runChild(argv,env,timeout,maximum=65536)
  if response.outcome!=childExited or response.status!=0:fail("fixed resource command failed")
  response.output.strip()
proc systemctl(args:seq[string]; timeout=10000):string =
  capture(@[Systemctl,"--user","--no-pager"] & args,timeout)
proc decimal(s:string; maximum:int):int =
  if s.len==0 or s.len>19:fail("invalid resource integer")
  for ch in s:
    if ch notin {'0'..'9'}:fail("invalid resource integer")
    let digit=ord(ch)-ord('0')
    if result>maximum div 10 or (result==maximum div 10 and digit>maximum mod 10):fail("resource integer bound")
    result=result*10+digit

proc whisperStatus():WhisperStatus =
  var fields=initTable[string,string]()
  for line in systemctl(@["show","--property=LoadState,ActiveState,MainPID",Whisper]).splitLines():
    let sep=line.find('=')
    if sep<=0:fail("invalid Whisper status")
    let key=line[0..<sep]
    if key notin ["LoadState","ActiveState","MainPID"] or fields.hasKey(key):fail("unexpected Whisper status")
    fields[key]=line[sep+1..^1]
  if fields.len!=3:fail("incomplete Whisper status")
  result=WhisperStatus(active:fields["ActiveState"],pid:decimal(fields["MainPID"],4194304))
proc stopped(s:WhisperStatus):bool=s.active in ["inactive","failed"] and s.pid==0

proc gpuValues(query:string; timeout=5000):seq[int] =
  if query notin ["--query-compute-apps=pid","--query-gpu=memory.free"]:fail("invalid GPU query")
  let output=capture(@[NvidiaSmi,query,"--format=csv,noheader,nounits"],timeout)
  if output.len==0:return
  for line in output.splitLines():
    result.add(decimal(line.strip(),high(int)))
proc gpuRelease(state:RecoveryState) =
  if not state.cuda:return
  var targets=initHashSet[int]()
  for item in state.processes:targets.incl(item.pid)
  if targets.len==0:return
  let until=clockMs()+20000
  var clear=0
  var backoff=50'i64
  while clockMs()<until:
    let remaining=int(until-clockMs())
    if remaining<=0:break
    var present=false
    for pid in gpuValues("--query-compute-apps=pid",min(remaining,5000)):
      if pid in targets:present=true
    if present:clear=0 else:inc clear
    if clear==2:return
    let delay=min(backoff,until-clockMs())
    if delay>0:sleep(int(delay))
    backoff=if backoff<100:100'i64 else:250'i64
  fail("GPU contexts did not retire")

proc availableRam():uint64 =
  var file:File
  if not open(file,"__INSTALLER_PATH_DIR_PROC__/meminfo",fmRead):fail("memory telemetry unavailable")
  defer:close(file)
  var data=newString(16385)
  let count=file.readBuffer(addr data[0],data.len)
  if count>=data.len:fail("memory telemetry bound")
  data.setLen(count)
  for line in data.splitLines():
    let fields=line.splitWhitespace()
    if fields.len==3 and fields[0]=="MemAvailable:" and fields[2]=="kB":
      return uint64(decimal(fields[1],high(int) div 1024))*1024
  fail("MemAvailable missing")

proc constrained(ram,vram:uint64):bool =
  result=availableRam()<ram
  if vram>0:
    let values=gpuValues("--query-gpu=memory.free")
    if values.len==0:fail("GPU memory telemetry missing")
    for value in values:
      if uint64(value)>high(uint64) div MiB:fail("GPU telemetry overflow")
      if uint64(value)*MiB<vram:result=true

proc readOptions(arguments:seq[string]; defaults:ResourceOptions):ResourceOptions =
  result=defaults
  var i=0
  while i<arguments.len:
    let raw=arguments[i]
    let eq=raw.find('=')
    let option=if eq>=0:raw[0..<eq] else:raw
    var value=if eq>=0:raw[eq+1..^1] else:""
    if option in ["-p","--prompt","-f","--file","-bf","--binary-file","-sp","--system-prompt",
        "--system-prompt-file","--chat-template","--chat-template-file","--grammar","--grammar-file",
        "--json-schema","--json-schema-file","--log-file","--log-prefix"]:
      if eq<0:inc i
    elif option in ["-m","--model","-c","--ctx-size","-ngl","--gpu-layers","--n-gpu-layers","--device"]:
      if eq<0:
        inc i
        if i>=arguments.len:fail("missing Llama resource argument")
        value=arguments[i]
      case option
      of "-m","--model":result.model=value
      of "-c","--ctx-size":result.context=value
      of "-ngl","--gpu-layers","--n-gpu-layers":result.layers=value
      of "--device":result.cpuOnly=value=="none"
      else:discard
    elif option in ["-nkvo","--no-kv-offload"]:result.kvOffload="0"
    inc i

proc multiply(a,b:uint64):uint64 =
  if b!=0 and a>uint64(high(int64)) div b:fail("memory estimate overflow")
  a*b
proc sum(a,b:uint64):uint64 =
  if a>uint64(high(int64)) or b>uint64(high(int64))-a:fail("memory estimate overflow")
  a+b

proc budget(model:GgufInfo; options:ResourceOptions):tuple[ram,vram:uint64] =
  let arch=model.architecture
  if arch.len==0:fail("model architecture missing")
  proc number(suffix:string; fallback:uint64):uint64 =
    let key=arch & "." & suffix
    if not model.metadata.hasKey(key):return fallback
    let value=model.metadata[key]
    if value.kind!=JInt or value.getBiggestInt() notin 1'i64..1048576'i64:fail("unsupported model memory metadata")
    uint64(value.getBiggestInt())
  let blocks=number("block_count",1)
  let embedding=number("embedding_length",8192)
  let heads=number("attention.head_count",1)
  let kvHeads=number("attention.head_count_kv",heads)
  let key=number("attention.key_length",max(1'u64,embedding div heads))
  let value=number("attention.value_length",key)
  var context=uint64(decimal(options.context,1048576))
  if context==0:
    let native=model.contextLength
    if native>1048576:fail("model context exceeds bound")
    context=if native>0:uint64(native) else:131072'u64
  let layers=if options.layers in ["-1","all","auto"]:blocks+1 else:uint64(decimal(options.layers,1048576))
  let kv=multiply(multiply(multiply(multiply(2,key+value),kvHeads),blocks),context)
  result.ram=sum(sum(model.sizeBytes,kv),1024*MiB)
  if layers>0 and not options.cpuOnly:
    let fraction=min(layers,blocks)
    result.vram=sum(multiply(model.sizeBytes,fraction) div blocks,256*MiB)
    if options.kvOffload!="0":result.vram=sum(result.vram,multiply(kv,fraction) div blocks)

proc launch(root:CoordinationRoot; binary:string; args:seq[string]; originalMask:Mode) =
  if binary notin [LlamaRoot & "llama-cli",LlamaRoot & "llama-server"] or not trustedBinary(binary):
    fail("unapproved Llama executable")
  var diagnostic=args
  if args.len==3 and args[0] in ["-tb","--threads-batch","--threads_batch"]:diagnostic=args[2..^1]
  if diagnostic in [@["-h"],@["--help"],@["--version"]]:
    discard umask(originalMask)
    execInherited(@[binary] & args)
  let options=readOptions(args,ResourceOptions(model:getEnv("LLAMA_ARG_MODEL"),context:getEnv("LLAMA_ARG_CTX_SIZE"),
    layers:getEnv("LLAMA_ARG_N_GPU_LAYERS"),kvOffload:getEnv("LLAMA_ARG_KV_OFFLOAD"),
    cpuOnly:existsEnv("CUDA_VISIBLE_DEVICES") and getEnv("CUDA_VISIBLE_DEVICES") in ["","-1"]))
  let estimate=budget(inspectGguf(options.model,false),options)
  let lease=root.openLock("leases.lock")
  defer:closeFd(lease)
  block:
    let admission=root.openLock("admission.lock")
    defer:closeFd(admission)
    boundedLock(admission,true,180000)
    boundedLock(lease,false,30000)
    var state=root.readState()
    let status=whisperStatus()
    let evict=status.active in ["active","activating","reloading"] and (state.restore or constrained(estimate.ram,estimate.vram))
    state.recordProcess(int(getpid()),true)
    state.cuda=state.cuda or estimate.vram>0
    var retired=RecoveryState(cuda:estimate.vram>0)
    if evict:
      state.restore=true
      if status.pid>1:
        state.recordProcess(status.pid,false)
        retired.recordProcess(status.pid,false)
    # The manager holds the path watch, not a resident poller. Publish
    # intent before requesting the guard to avoid the idle-exit/start race.
    discard systemctl(@["start",GuardPath])
    root.writeState(state)
    discard systemctl(@["start",Guard])
    if evict:
      discard systemctl(@["stop",Whisper],15000)
      if not stopped(whisperStatus()):fail("Whisper teardown incomplete")
      gpuRelease(retired)
    if constrained(estimate.ram,estimate.vram):fail("insufficient memory for requested Llama settings")
    inheritLease(lease)
  discard umask(originalMask)
  execInherited(@[binary] & args)

proc allowed(root:CoordinationRoot):bool =
  var state=root.readState()
  if not state.restore:return true
  let lease=root.openLock("leases.lock")
  defer:closeFd(lease)
  if not tryLock(lease,true):return false
  state=root.readState()
  if not state.restore:return true
  let live=firstLive(state)
  if live>=0:closeFd(live);return false
  gpuRelease(state)
  true

proc restoreWhisper() =
  discard systemctl(@["--no-block","start",Whisper])
  let until=clockMs()+130000
  var backoff=100'i64
  while clockMs()<until:
    let status=whisperStatus()
    if status.active=="active" and status.pid>1:return
    if status.active=="failed":fail("Whisper recovery failed")
    let delay=min(backoff,until-clockMs())
    if delay>0:sleep(int(delay))
    backoff=if backoff<250:250'i64 elif backoff<500:500'i64 else:1000'i64
  fail("Whisper recovery deadline")

proc watch(root:CoordinationRoot) =
  while true:
    # Block on the kernel lease outside admission. No periodic process or
    # service scans while Llama runs; new launchers may still acquire SH.
    let waitFd=root.openLock("leases.lock")
    try:waitExclusive(waitFd)
    finally:closeFd(waitFd)
    var live:cint= -1
    try:
      let admission=root.openLock("admission.lock")
      defer:closeFd(admission)
      boundedLock(admission,true,180000)
      let lease=root.openLock("leases.lock")
      defer:closeFd(lease)
      if not tryLock(lease,true):continue
      let state=root.readState()
      if state.processes.len==0:
        root.clearState()
        return
      let status=if state.restore:whisperStatus() else:WhisperStatus()
      live=firstLive(state,status.pid)
      if live<0:
        if state.restore:
          if systemctl(@["show","--property=ActiveState","--value","labwc-session.target"])!="active":
            fail("desktop session no longer active")
          discard systemctl(@["stop",Whisper],15000)
          if not stopped(whisperStatus()):fail("Whisper teardown incomplete")
        gpuRelease(state)
        # Keep admission while allowing Whisper's independent ExecCondition
        # to take the lease. A new Llama cannot enter between start and clear.
        unlock(lease)
        if state.restore:restoreWhisper()
        root.clearState()
        return
    except CatchableError:
      closeFd(live)
      raise
    if live>=0:
      try:waitExit(live)
      finally:closeFd(live)

proc selfTest():bool =
  if not ggufSelfTest() or not stateSelfTest():return false
  let defaults=ResourceOptions(model:"fixture",context:"4096",layers:"8",kvOffload:"1")
  let options=readOptions(@["-p","--gpu-layers","--ctx-size=8192","--no-kv-offload"],defaults)
  if options.layers!="8" or options.context!="8192" or options.kvOffload!="0":return false
  let info=GgufInfo(sizeBytes:1024*MiB,metadata: %*{"general.architecture":"fixture",
    "fixture.block_count":16,"fixture.embedding_length":1024,"fixture.attention.head_count":8,
    "fixture.attention.head_count_kv":2})
  let estimate=budget(info,options)
  estimate.ram>2048*MiB and estimate.vram==768*MiB

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if args != @["watch"] and args != @["whisper-allowed"] and (args.len<2 or args[0]!="run"):return 64
  let originalMask=umask(0o077)
  let root=openCoordination()
  defer:root.close()
  if args == @["watch"]:watch(root)
  elif args == @["whisper-allowed"]:return (if allowed(root):0 else:1)
  else:launch(root,args[1],(if args.len>2:args[2..^1] else: @[]),originalMask)
  0
try:quit(main())
except CatchableError:
  # No prompts, paths from argv, credentials or command output in the log.
  stderr.writeLine("llama-whisper: operation rejected or recovery pending")
  quit(255)
