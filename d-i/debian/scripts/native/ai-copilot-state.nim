## Versioned AI settings contract. The legacy settings filename and lock
## identity remain stable so a desktop upgrade cannot lose user selections.
import std/[json,monotimes,os,posix,strutils,times]
import bounded_json,native_session_account,native_trusted_paths,ai_runtime_config

const
  SettingsLimits* = JsonLimits(bytes:262144,depth:12,nodes:16384,members:4096,stringBytes:32768)
  ReasoningLevels* = ["default","low","medium","high","xhigh"]
  PromptPresets* = ["","coding","code-review","security-review","deep-reasoning","concise-summary","brainstorm","shell-safety"]
  RuntimeFields* = ["context","threads","batch","gpu_layers","gpu_layers_overridden"]

proc defaultRuntime*():JsonNode =
  %*{"context":0,"threads":0,"batch":0,"gpu_layers":0,"gpu_layers_overridden":0}

proc defaultSettings*():JsonNode =
  result = %*{"version":1,"codex":{"project":"","recent_projects":[],"model":"","reasoning":"default"},
    "llama":{"active_model":"","default_model":"","aliases":{},"favorite_models":[],"recent_models":[],
      "persistent_memory":0,"prompt_history":[],"system_prompt":"","preset":"","runtime":{}},
    "whisper":{"active_model":"","language":"auto","output":"file","post_processing":"raw"}}
  result["llama"]["runtime"]=defaultRuntime()

proc settingNumber*(node:JsonNode; maximum:int):int =
  if node==nil:reject("missing setting number")
  case node.kind
  of JInt:requireInt(node,0,maximum)
  of JString:decimal(requireText(node,1,12),0,maximum)
  else:reject("invalid setting number")

proc settingText*(node:JsonNode; maximum:int):string =
  if node==nil or node.kind!=JString:reject("invalid setting text")
  result=node.getStr()
  if result.len>maximum or '\0' in result or '\r' in result or '\n' in result:
    reject("invalid setting text")

proc nameToken*(s:string; maximum:int; extra:set[char]={'.','_','-'}):bool =
  const Alnum={'a'..'z','A'..'Z','0'..'9'}
  if s.len<1 or s.len>maximum or s[0] notin Alnum:return false
  for ch in s:
    if ch notin Alnum+extra:return false
  true

proc languageValid*(s:string):bool =
  if s=="auto":return true
  if s.len notin 2..3:return false
  for ch in s:
    if ch notin {'a'..'z'}:return false
  true

proc pathText(node:JsonNode):string =
  result=settingText(node,4096)
  if result.len>0 and not admittedAbsolutePath(result):reject("noncanonical setting path")

proc pathArray(node:JsonNode; maximum:int) =
  requireArray(node,0,maximum)
  for item in node:
    if pathText(item).len==0:reject("empty settings path")

proc validateSettings*(doc:JsonNode) =
  exactKeys(doc,["version","codex","llama","whisper"])
  discard requireInt(doc["version"],1,1)
  let codex=doc["codex"]
  exactKeys(codex,["project","recent_projects","model","reasoning"])
  discard pathText(codex["project"])
  pathArray(codex["recent_projects"],20)
  let model=settingText(codex["model"],128)
  if model.len>0 and not nameToken(model,128,{'.','_',':','/','-'}):
    reject("invalid Codex model")
  if settingText(codex["reasoning"],16) notin ReasoningLevels:reject("invalid Codex reasoning")
  let llama=doc["llama"]
  exactKeys(llama,["active_model","default_model","aliases","favorite_models","recent_models",
    "persistent_memory","prompt_history","system_prompt","preset","runtime"])
  for key in ["active_model","default_model"]:discard pathText(llama[key])
  let aliases=llama["aliases"]
  if aliases.kind!=JObject or aliases.len>32:reject("invalid aliases")
  for key,value in aliases:
    if not nameToken(key,32) or pathText(value).len==0:reject("invalid alias")
  pathArray(llama["favorite_models"],32)
  pathArray(llama["recent_models"],20)
  discard settingNumber(llama["persistent_memory"],1)
  requireArray(llama["prompt_history"],0,20)
  for entry in llama["prompt_history"]:
    exactKeys(entry,["prompt","created_at"])
    discard settingText(entry["prompt"],16384)
    let stamp=entry["created_at"]
    case stamp.kind
    of JInt:
      if stamp.getBiggestInt() notin 0'i64..999999999999'i64:reject("invalid prompt timestamp")
    of JString:
      let s=settingText(stamp,12)
      if s.len==0:reject("invalid prompt timestamp")
      for ch in s:
        if ch notin {'0'..'9'}:reject("invalid prompt timestamp")
    else:reject("invalid prompt timestamp")
  discard settingText(llama["system_prompt"],8192)
  if settingText(llama["preset"],32) notin PromptPresets:reject("invalid prompt preset")
  let runtime=llama["runtime"]
  exactKeys(runtime,RuntimeFields)
  for key in RuntimeFields:
    discard settingNumber(runtime[key],if key=="gpu_layers_overridden":1 else:9999999)
  let whisper=doc["whisper"]
  exactKeys(whisper,["active_model","language","output","post_processing"])
  discard pathText(whisper["active_model"])
  if not languageValid(settingText(whisper["language"],8)) or
      settingText(whisper["output"],16) notin ["file","clipboard","both"] or
      settingText(whisper["post_processing"],16) notin ["raw","normalize"]:
    reject("invalid Whisper settings")

proc decodeSettings*(raw:string):JsonNode =
  result=strictJson(raw,SettingsLimits)
  validateSettings(result)

proc settingsRoot*(account:DesktopAccount):string =
  account.home & "/.config/labwc-ai-copilots"
proc settingsPath*(account:DesktopAccount):string = settingsRoot(account) & "/settings.json"

proc directoryExists(path:string; uid:uint32):bool =
  var st:Stat
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return false
    raiseOSError(osLastError())
  if not S_ISDIR(st.st_mode) or uint32(st.st_uid)!=uid or (st.st_mode and Mode(0o022))!=0:
    reject("unsafe settings directory")
  true

proc settingsSnapshot*(account:DesktopAccount):JsonNode =
  if not directoryExists(account.home & "/.config",account.uid) or
      not directoryExists(settingsRoot(account),account.uid):return defaultSettings()
  var st:Stat
  let path=settingsPath(account)
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return defaultSettings()
    raiseOSError(osLastError())
  decodeSettings(readPrivateFile(path,SettingsLimits.bytes))

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
/* The pinned directory prevents redirection of the lock or publication. */
static int ai_settings_dir(const char *home,int create) {
    int fd=open(home,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW),next=-1;
    struct stat s;
    const char *names[]={".config","labwc-ai-copilots"};
    if(fd<0)return -1;
    for(int i=0;i<3;i++){
        if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=getuid()||(s.st_mode&022))goto fail;
        if(i==2){
            if(create&&fchmod(fd,0700))goto fail;
            return fd;
        }
        next=openat(fd,names[i],O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(next<0&&create&&errno==ENOENT){
            if(mkdirat(fd,names[i],0700)&&errno!=EEXIST)goto fail;
            next=openat(fd,names[i],O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        }
        if(next<0)goto fail;
        close(fd);fd=next;
    }
fail:
    close(fd);return -1;
}
static int ai_settings_lock(int dir) {
    struct stat s;
    int fd=openat(dir,"settings.lock",O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0)return -1;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=getuid()||
       s.st_nlink!=1||(s.st_mode&07777)!=0600){close(fd);return -1;}
    if(flock(fd,LOCK_EX|LOCK_NB)){
        int busy=errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR;
        close(fd);return busy?-2:-1;
    }
    return fd;
}
static int ai_settings_read(int dir,char *buf,size_t cap) {
    int fd=openat(dir,"settings.json",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat before,after,named;
    int rc=-1;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=getuid()||
       before.st_nlink!=1||(before.st_mode&07777)!=0600||
       before.st_size<=0||(uint64_t)before.st_size>=cap)goto done;
    size_t used=0;
    while(used<cap){
        ssize_t got=read(fd,buf+used,cap-used);
        if(got<0&&errno==EINTR)continue;
        if(got<0)goto done;
        if(!got)break;
        used+=(size_t)got;
    }
    if(used!=(size_t)before.st_size||fstat(fd,&after)||
       fstatat(dir,"settings.json",&named,AT_SYMLINK_NOFOLLOW)||
       after.st_dev!=before.st_dev||after.st_ino!=before.st_ino||
       after.st_size!=before.st_size||
       after.st_mtim.tv_sec!=before.st_mtim.tv_sec||after.st_mtim.tv_nsec!=before.st_mtim.tv_nsec||
       after.st_ctim.tv_sec!=before.st_ctim.tv_sec||after.st_ctim.tv_nsec!=before.st_ctim.tv_nsec||
       named.st_dev!=after.st_dev||named.st_ino!=after.st_ino||
       named.st_ctim.tv_sec!=after.st_ctim.tv_sec||named.st_ctim.tv_nsec!=after.st_ctim.tv_nsec)goto done;
    rc=(int)used;
done: close(fd);return rc;
}
static int ai_settings_publish(int dir,const char *data,size_t size) {
    int fd=-1,created=0,rc=-1;
    char name[64];
    for(int attempt=0;attempt<8;attempt++){
        uint64_t random;
        if(getrandom(&random,sizeof random,0)!=sizeof random)goto done;
        snprintf(name,sizeof name,".settings.%016llx",(unsigned long long)random);
        fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
        if(fd>=0){created=1;break;}
        if(errno!=EEXIST)goto done;
    }
    if(fd<0)goto done;
    size_t used=0;
    while(used<size){
        ssize_t n=write(fd,data+used,size-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        used+=(size_t)n;
    }
    if(fsync(fd))goto done;
    if(close(fd)){fd=-1;goto done;}
    fd=-1;
    if(renameat(dir,name,dir,"settings.json"))goto done;
    created=0;
    if(fsync(dir))goto done;
    rc=0;
done:
    if(fd>=0)close(fd);
    if(created)unlinkat(dir,name,0);
    return rc;
}
""".}
proc dirRaw(home:cstring; create:cint):cint {.importc:"ai_settings_dir",nodecl.}
proc lockRaw(dir:cint):cint {.importc:"ai_settings_lock",nodecl.}
proc readRaw(dir:cint; data:pointer; cap:csize_t):cint {.importc:"ai_settings_read",nodecl.}
proc publishRaw(dir:cint; data:cstring; size:csize_t):cint {.importc:"ai_settings_publish",nodecl.}

proc mutateSettings*(account:DesktopAccount; change:proc(doc:JsonNode) {.closure.}) =
  let dir=dirRaw(account.home.cstring,1)
  if dir<0:reject("unsafe settings directory")
  defer:discard posix.close(dir)
  let deadline=getMonoTime().ticks+5_000_000_000'i64
  var lock:cint
  var backoff=5'i64
  while true:
    lock=lockRaw(dir)
    if lock>=0:break
    if lock != -2 or getMonoTime().ticks>=deadline:reject("settings lock unavailable")
    let remaining=(deadline-getMonoTime().ticks) div 1_000_000
    if remaining>0:sleep(int(min(backoff,remaining)))
    backoff=if backoff<10:10'i64 elif backoff<25:25'i64 else:50'i64
  defer:discard posix.close(lock)
  var raw=newString(SettingsLimits.bytes+1)
  let count=readRaw(dir,addr raw[0],csize_t(raw.len))
  if count<0:reject("settings read rejected")
  raw.setLen(int(count))
  let doc=if raw.len==0:defaultSettings() else:decodeSettings(raw)
  let before= $doc
  change(doc)
  validateSettings(doc)
  let after= $doc
  if raw.len==0 or after!=before:
    let data=after & "\n"
    if data.len>SettingsLimits.bytes:reject("settings exceed byte bound")
    if publishRaw(dir,data.cstring,csize_t(data.len))!=0:
      reject("settings publication failed or requires reconciliation")

proc rememberUnique*(array:JsonNode; value:string; maximum:int):JsonNode =
  result=newJArray()
  result.add(%value)
  for item in array:
    if result.len>=maximum:break
    if item.getStr()!=value:result.add(item)

proc appendPrompt*(account:DesktopAccount; prompt:string) =
  mutateSettings(account,proc(doc:JsonNode) =
    let old=doc["llama"]["prompt_history"]
    var history=newJArray()
    history.add(%*{"prompt":prompt,"created_at":getTime().toUnix()})
    for item in old:
      if history.len>=20:break
      history.add(item)
    doc["llama"]["prompt_history"]=history)

proc selectedModel*(doc:JsonNode; family,configured:string):string =
  if family=="llama":
    for key in ["active_model","default_model"]:
      let model=doc["llama"][key].getStr()
      if model.len>0:return model
  elif family=="whisper":
    let model=doc["whisper"]["active_model"].getStr()
    if model.len>0:return model
  else:reject("invalid model family")
  configured

proc llamaOverrides*(doc:JsonNode; model:string):seq[string] =
  if not admittedAbsolutePath(model):reject("invalid model selection")
  let runtime=doc["llama"]["runtime"]
  for (field,variable) in [("context","LLAMA_ARG_CTX_SIZE"),("threads","LLAMA_ARG_THREADS"),("batch","LLAMA_ARG_BATCH")]:
    let value=settingNumber(runtime[field],9999999)
    if value>0:result.add(variable & "=" & $value)
  if settingNumber(runtime["gpu_layers_overridden"],1)==1:
    result.add("LLAMA_ARG_N_GPU_LAYERS=" & $settingNumber(runtime["gpu_layers"],9999999))
  result.add("LLAMA_ARG_MODEL=" & model)

proc settingsSelfTest*():bool =
  let doc=decodeSettings($defaultSettings())
  if llamaOverrides(doc,"/default.gguf") != @["LLAMA_ARG_MODEL=/default.gguf"]:return false
  doc["llama"]["active_model"] = %"/selected.gguf"
  doc["llama"]["runtime"]["threads"] = %"8"
  doc["llama"]["runtime"]["gpu_layers_overridden"] = %1
  validateSettings(doc)
  if selectedModel(doc,"llama","/default.gguf")!="/selected.gguf" or
      llamaOverrides(doc,"/selected.gguf") != @["LLAMA_ARG_THREADS=8","LLAMA_ARG_N_GPU_LAYERS=0","LLAMA_ARG_MODEL=/selected.gguf"]:return false
  if $rememberUnique(%*["b","a","c"],"a",2)!="""["a","b"]""":return false
  for raw in [($doc).replace("/selected.gguf","../selected.gguf"),($doc).replace("\"version\":1","\"version\":2"),
      ($doc).replace("\"reasoning\":\"default\"","\"reasoning\":\"invalid\"")]:
    var rejected=false
    try:discard decodeSettings(raw)
    except CatchableError:rejected=true
    if not rejected:return false
  true
