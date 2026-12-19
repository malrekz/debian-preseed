## Shared, typed catalog and endpoint admission for the native AI owners.
## Parse only bounded ASCII TSV and strict JSON. No shell or network access.
import std/[json,os,posix,sets,strutils,uri]
import bounded_json,native_trusted_paths

const
  CatalogDirectory* = "__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/labwc-ai-copilots"
  SystemAnchor="__INSTALLER_PATH_DIR_USR__"
  Header="id\tdisplay_name\tlanguage\tparameters\tfile_mib\tmin_ram_gib\trecommended_ram_gib\tcpu_cores\tweights\trepository\trevision\tremote_filename\tlocal_filename\tnotes"
  MaxModelBytes* = high(int64)-1073741824'i64
  Alnum={'a'..'z','A'..'Z','0'..'9'}
  FilenameChars=Alnum+{'.','_','-'}
  LowerHex={'0'..'9','a'..'f'}
  MetadataLimits=JsonLimits(bytes:4194304,depth:32,nodes:240000,members:16384,stringBytes:262144)
  EndpointLimits=JsonLimits(bytes:8192,depth:4,nodes:32,members:8,stringBytes:2048)
type
  Family* = enum llamaFamily, whisperFamily
  CatalogEntry* = object
    id*,displayName*,language*,parameters*,cpuCores*,weights*,repository*,revision*,remoteFilename*,localFilename*,notes*:string
    fileMib*,minRamGib*,recommendedRamGib*:int64
  Endpoints* = object
    web*,api*:string
  InstallRequest* = object
    url*,filename*,digest*:string
    size*:int64

proc reject*(message:string) {.noreturn.}=raise newException(ValueError,message)
proc family*(name:string):Family =
  case name
  of "llama":llamaFamily
  of "whisper":whisperFamily
  else:reject("unsupported model family")
proc familyName*(kind:Family):string =
  if kind==llamaFamily:"llama" else:"whisper"
proc magic*(kind:Family):string =
  if kind==llamaFamily:"GGUF" else:"lmgg"
proc modelDirectory*(kind:Family):string =
  "__INSTALLER_PATH_DIR_POOL__/cache/" & familyName(kind) & "/models"

proc permitted(s:string; chars:set[char]; minimum,maximum:int):bool =
  if s.len<minimum or s.len>maximum:return false
  for ch in s:
    if ch notin chars:return false
  true

proc validFilename*(kind:Family; name:string):bool =
  if ".." in name:return false
  var stem:string
  if kind==llamaFamily:
    if not name.endsWith(".gguf"):return false
    stem=name[0..<name.len-5]
  else:
    if not name.startsWith("ggml-") or not name.endsWith(".bin") or name.len<=9:return false
    stem=name[5..<name.len-4]
  permitted(stem,FilenameChars,1,128) and stem[0] in Alnum

proc validId*(id:string):bool =
  const IdChars={'a'..'z','0'..'9'}
  permitted(id,IdChars+{'.','_','-'},1,64) and id[0] in IdChars and ".." notin id

proc validDigest*(digest:string):bool=permitted(digest,LowerHex,64,64)

proc positive*(s:string; maximum:int64):int64 =
  if s.len notin 1..19 or s[0] notin {'1'..'9'}:reject("invalid positive integer")
  for ch in s:
    if ch notin {'0'..'9'}:reject("invalid positive integer")
    let digit=int64(ord(ch)-ord('0'))
    if result>maximum div 10 or (result==maximum div 10 and digit>maximum mod 10):
      reject("integer exceeds supported bound")
    result=result*10+digit

proc textField(s:string; maximum:int) =
  if not permitted(s,{' '..'~'},1,maximum) or s[0]==' ' or s[^1]==' ':
    reject("invalid catalog text field")

proc cpuCores(s:string) =
  let parts=s.split('-')
  if parts.len notin 1..2:reject("invalid CPU core range")
  let low=positive(parts[0],128)
  if parts.len==2 and positive(parts[1],128)<low:reject("reversed CPU core range")

proc parameters(s:string) =
  if s.len<2 or s[^1] notin {'M','B'}:reject("invalid parameter count")
  let parts=s[0..<s.len-1].split('.')
  if parts.len notin 1..2 or not permitted(parts[0],{'0'..'9'},1,4) or
      (parts.len==2 and not permitted(parts[1],{'0'..'9'},1,2)):
    reject("invalid parameter count")

proc repository(s:string) =
  let parts=s.split('/')
  if parts.len!=2:reject("invalid catalog repository")
  for part in parts:
    if not permitted(part,FilenameChars,1,96) or part[0] notin Alnum:
      reject("invalid catalog repository")

proc parseCatalog*(kind:Family; raw:string):seq[CatalogEntry] =
  if raw.len notin 1..262144 or raw[^1]!='\n':reject("invalid catalog framing")
  for ch in raw:
    if ch notin {'\t','\n',' '..'~'}:reject("invalid catalog encoding")
  let lines=raw.split('\n')
  if lines.len-2 notin 40..50 or lines[0]!=Header:reject("invalid catalog header or row count")
  var ids=initHashSet[string]()
  var filenames=initHashSet[string]()
  var display=initHashSet[string]()
  var remote=initHashSet[string]()
  for i in 1..<lines.high:
    if lines[i].len notin 1..1024:reject("invalid catalog row length")
    let v=lines[i].split('\t')
    if v.len!=14 or not validId(v[0]):reject("invalid catalog row")
    textField(v[1],48)
    textField(v[2],24)
    if v[2][0] notin {'A'..'Z','a'..'z'} or not permitted(v[2],{'A'..'Z','a'..'z',' ','+','/','-'},1,24):
      reject("invalid catalog language")
    parameters(v[3])
    let size=positive(v[4],MaxModelBytes div 1048576)
    let minimum=positive(v[5],256)
    let recommended=positive(v[6],512)
    if recommended<minimum:reject("invalid catalog RAM recommendation")
    cpuCores(v[7])
    if not permitted(v[8],Alnum+{'.','_','+','-'},1,24) or v[8][0] notin Alnum:
      reject("invalid model weights")
    repository(v[9])
    if not permitted(v[10],LowerHex,40,40) or not validFilename(kind,v[11]) or not validFilename(kind,v[12]):
      reject("invalid revision or model filename")
    textField(v[13],120)
    let filename=v[12].toLowerAscii()
    let shown=(v[1] & "\t" & v[8]).toLowerAscii()
    let identity=v[9] & "\t" & v[10] & "\t" & v[11]
    if v[0] in ids or filename in filenames or shown in display or identity in remote:
      reject("duplicate model catalog identity")
    ids.incl(v[0]);filenames.incl(filename);display.incl(shown);remote.incl(identity)
    result.add(CatalogEntry(id:v[0],displayName:v[1],language:v[2],parameters:v[3],
      fileMib:size,minRamGib:minimum,recommendedRamGib:recommended,cpuCores:v[7],weights:v[8],
      repository:v[9],revision:v[10],remoteFilename:v[11],localFilename:v[12],notes:v[13]))

proc canonical*(path:string):bool =
  try:expandFilename(path)==path
  except OSError:false

proc managedData(path:string; maximum:int):string =
  var directory,st:Stat
  if lstat(CatalogDirectory.cstring,directory)!=0 or not S_ISDIR(directory.st_mode) or
      directory.st_uid!=Uid(0) or directory.st_gid!=Gid(0) or
      (directory.st_mode and Mode(0o7777))!=Mode(0o755) or not canonical(CatalogDirectory):
    reject("unsafe model catalog directory")
  if lstat(path.cstring,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or
      st.st_gid!=Gid(0) or st.st_nlink!=1 or (st.st_mode and Mode(0o7777))!=Mode(0o644) or
      not canonical(path):reject("unsafe model catalog data")
  readTrustedFile(SystemAnchor,path,maximum)

proc catalogEntries*(kind:Family):seq[CatalogEntry] =
  parseCatalog(kind,managedData(CatalogDirectory & "/" & familyName(kind) & "-models.tsv",262144))
proc catalogEntry*(kind:Family; id:string):CatalogEntry =
  if not validId(id):reject("invalid model catalog identifier")
  for entry in catalogEntries(kind):
    if entry.id==id:return entry
  reject("unknown model catalog identifier")

proc validHttps*(url:string):bool =
  if url.len notin 9..2048 or not url.startsWith("https://"):return false
  for ch in url:
    if ord(ch)<=32 or ord(ch)>=127 or ch in {'"','\\','#'}:return false
  var endAt=url.len
  for delimiter in ['/', '?']:
    let index=url.find(delimiter,8)
    if index>=0:endAt=min(endAt,index)
  let authority=url[8..<endAt]
  if authority.len==0 or '@' in authority or '%' in authority:return false
  try:
    let value=parseUri(url)
    return value.scheme=="https" and value.hostname.len>0 and value.username.len==0 and value.password.len==0
  except ValueError:return false

proc endpointPolicy*(raw:string):Endpoints =
  let node=strictJson(raw,EndpointLimits)
  exactKeys(node,["huggingface_web_base_url","huggingface_api_base_url"])
  result=Endpoints(web:requireText(node["huggingface_web_base_url"],9,2048),
    api:requireText(node["huggingface_api_base_url"],9,2048))
  for base in [result.web,result.api]:
    if not validHttps(base) or base.endsWith("/") or '?' in base:reject("invalid model service endpoint")

proc endpoints*():Endpoints = endpointPolicy(managedData(CatalogDirectory & "/endpoints.json",8192))

proc validateRequest*(kind:Family; request:InstallRequest; policy:Endpoints) =
  if not validHttps(request.url) or not request.url.startsWith(policy.web & "/") or
      not validFilename(kind,request.filename) or not validDigest(request.digest) or
      request.size<4 or request.size>MaxModelBytes:
    reject("invalid model installation request")

proc metadataUrl*(entry:CatalogEntry; policy:Endpoints):string =
  policy.api & "/models/" & entry.repository & "/revision/" & entry.revision & "?blobs=true"

proc resolveMetadata*(kind:Family; entry:CatalogEntry; policy:Endpoints; raw:string):InstallRequest =
  let metadata=strictJson(raw,MetadataLimits)
  if metadata.kind!=JObject:reject("invalid model repository metadata")
  for key in ["id","modelId"]:
    if requireText(metadata{key},1,193)!=entry.repository:reject("model repository identity mismatch")
  if requireText(metadata{"sha"},40,40)!=entry.revision:reject("model revision mismatch")
  for key in ["private","gated","disabled"]:
    if requireBool(metadata{key}):reject("private, gated or disabled model repository")
  let siblings=metadata{"siblings"}
  requireArray(siblings,1,10000)
  var match:JsonNode
  for sibling in siblings:
    if sibling.kind==JObject and sibling.hasKey("rfilename") and sibling["rfilename"].kind==JString and
        sibling["rfilename"].getStr()==entry.remoteFilename:
      if match!=nil:reject("ambiguous model metadata file")
      match=sibling
  if match==nil or not match.hasKey("lfs") or match["lfs"].kind!=JObject:
    reject("catalog file is not a unique LFS object")
  let lfs=match["lfs"]
  let size=requireInt(lfs{"size"},4,int(MaxModelBytes))
  if match.hasKey("size") and requireInt(match["size"],4,int(MaxModelBytes))!=size:
    reject("model byte counts disagree")
  result=InstallRequest(url:policy.web & "/" & entry.repository & "/resolve/" & entry.revision &
    "/" & entry.remoteFilename & "?download=true",filename:entry.localFilename,
    digest:requireText(lfs{"sha256"},64,64),size:int64(size))
  validateRequest(kind,result,policy)

proc catalogSelfTest*():bool =
  if not validFilename(llamaFamily,"Model-Q4.gguf") or not validFilename(whisperFamily,"ggml-base.en.bin"):
    return false
  for name in ["../bad.gguf","/model.gguf","bad..file.gguf","model.bin","-model.gguf"]:
    if validFilename(llamaFamily,name):return false
  let policy=endpointPolicy("""{"huggingface_web_base_url":"https://huggingface.co","huggingface_api_base_url":"https://huggingface.co/api"}""")
  if validHttps("https://user@huggingface.co/foo") or validHttps("http://huggingface.co/foo"):return false
  var raw=Header & "\n"
  for i in 1..40:
    raw.add("model-" & $i & "\tModel " & $i & "\tEnglish\t1B\t1024\t2\t4\t2-4\tQ4\towner/repo\t" &
      repeat('a',40) & "\tm" & $i & ".gguf\tm" & $i & ".gguf\tFixture\n")
  let entries=parseCatalog(llamaFamily,raw)
  if entries.len!=40 or entries[0].fileMib!=1024:return false
  let entry=entries[0]
  let metadata= $(%*{"id":entry.repository,"modelId":entry.repository,"sha":entry.revision,
    "private":false,"gated":false,"disabled":false,"siblings":[{"rfilename":entry.remoteFilename,
    "size":4,"lfs":{"sha256":repeat('b',64),"size":4}}]})
  let request=resolveMetadata(llamaFamily,entry,policy,metadata)
  if request.size!=4 or request.filename!="m1.gguf":return false
  for invalid in [raw.replace("model-2\t","model-1\t"),raw.replace("owner/repo","owner/../repo")]:
    var rejected=false
    try:discard parseCatalog(llamaFamily,invalid)
    except CatchableError:rejected=true
    if not rejected:return false
  true
