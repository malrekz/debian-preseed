## Private phone role only: never serialize this policy, its endpoint, or
## credentials across the coordinator channel. The managed file is data.
import std/[strutils,tables,unicode,json]
import "../labwc-appearance/bounded_json"
import ../core/deadlines
import ./[phone_wire,dav_origin]

{.compile:"phone_http.c".}
type RawPhoneReply {.importc:"struct lc_phone_reply",header:"\"phone_http.h\"",bycopy.} = object
  status:clong
  body_len:csize_t
  retry_seconds:cuint
  body:array[16384,char]
{.push importc,cdecl,header:"\"phone_http.h\"".}
proc lc_phone_policy_read(directory:cstring; gid:uint32; output:pointer; cap:csize_t):cint
proc lc_phone_post(url,auth:cstring; provider:cint; body:pointer; len:csize_t;
                   timeout_ms:clong; reply:ptr RawPhoneReply):cint
proc lc_phone_fixture():cint
{.pop.}

type
  PhonePolicy* = object
    values:Table[string,string]
    timeoutSeconds:int
  PhoneDestination* = object
    url,auth,chat:string
    timeoutSeconds:int
    provider:PhoneProvider

const keys=["ENABLED","TELEGRAM_ENABLED","TELEGRAM_API_BASE","TELEGRAM_API_KEY",
  "TELEGRAM_CHAT_ID","NTFY_ENABLED","NTFY_BASE_URL","NTFY_TOPIC","NTFY_ACCESS_TOKEN",
  "NTFY_READER_ACCESS_CONFIRMED","HTTP_TIMEOUT_SECONDS"]

proc reject() {.noreturn.} = raise newException(ValueError,"managed phone policy rejected")

proc decodePolicy*(raw:string):PhonePolicy =
  if raw.len notin 1..32768 or validateUtf8(raw) != -1:reject()
  for line in raw.split('\n'):
    let cleaned=strutils.strip(line)
    if cleaned.len==0 or cleaned.startsWith("#"):continue
    let eq=line.find('=')
    if eq<13 or not line.startsWith("LABWC_PLANS_") or line.len<eq+3 or
        line[eq+1]!='\'' or line[^1]!='\'':reject()
    let key=line[12..<eq]
    let value=line[eq+2..^2]
    if key notin keys or result.values.hasKey(key):reject()
    for rune in value.runes:
      if int(rune)<32 or int(rune) in 127..159 or int(rune)==39:reject()
    result.values[key]=value
  for key in keys:
    if key!="HTTP_TIMEOUT_SECONDS" and not result.values.hasKey(key):reject()
  for key in ["ENABLED","TELEGRAM_ENABLED","NTFY_ENABLED","NTFY_READER_ACCESS_CONFIRMED"]:
    if result.values[key] notin ["true","false"]:reject()
  let timeout=result.values.getOrDefault("HTTP_TIMEOUT_SECONDS","10")
  if timeout.len notin 1..3:reject()
  for ch in timeout:
    if ch notin {'0'..'9'}:reject()
  result.timeoutSeconds=parseInt(timeout)
  if result.timeoutSeconds notin 1..120:reject()

proc readPolicy*(gid:uint32):string =
  result=newString(32769)
  let count=lc_phone_policy_read("__INSTALLER_PATH_DIR_ETC__/labwc",gid,addr result[0],csize_t(result.len))
  if count<=0:reject()
  result.setLen(int(count))

proc digits(value:string; minimum,maximum:int):bool =
  if value.len notin minimum..maximum:return false
  for ch in value:
    if ch notin {'0'..'9'}:return false
  true

proc tokenChars(value:string; minimum,maximum:int):bool =
  if value.len notin minimum..maximum:return false
  for ch in value:
    if ch notin {'0'..'9','a'..'z','A'..'Z','_','-'}:return false
  true

proc baseUrl(raw:string; allowPath:bool):string =
  if not raw.startsWith("https://") or raw.len notin 9..3500:reject()
  let slash=raw.find('/',8)
  let authority=if slash<0:raw[8..^1] else:raw[8..<slash]
  let colon=authority.find(':')
  let host=if colon<0:authority else:authority[0..<colon]
  result=originText(parseOrigin("https://" & host))
  if colon>=0:
    let port=authority[colon+1..^1]
    if not digits(port,1,5) or parseInt(port) notin 1..65535:reject()
    result.add(":" & $parseInt(port))
  if slash>=0:
    let path=raw[slash..^1]
    if not allowPath and path!="/":reject()
    for ch in path:
      if ch notin {'0'..'9','a'..'z','A'..'Z','/','.','_','~','-'}:reject()
    if "//" in path:reject()
    for segment in path.split('/'):
      if segment in [".",".."]:reject()
    if path.len>1:result.add(strutils.strip(path,trailing=true,leading=false,chars={'/'}))

proc destination*(policy:PhonePolicy; provider:PhoneProvider):PhoneDestination =
  let v=policy.values
  if v["ENABLED"]!="true":reject()
  result.provider=provider
  result.timeoutSeconds=policy.timeoutSeconds
  case provider
  of telegramProvider:
    if v["TELEGRAM_ENABLED"]!="true":reject()
    let token=v["TELEGRAM_API_KEY"].split(':')
    if token.len!=2 or not digits(token[0],5,16) or not tokenChars(token[1],20,128):reject()
    result.chat=v["TELEGRAM_CHAT_ID"]
    let chat=if result.chat.startsWith("-"):result.chat[1..^1] else:result.chat
    if not digits(chat,1,20):reject()
    result.url=baseUrl(v["TELEGRAM_API_BASE"],false) & "/bot" & v["TELEGRAM_API_KEY"] & "/sendMessage"
  of ntfyProvider:
    if v["NTFY_ENABLED"]!="true" or v["NTFY_READER_ACCESS_CONFIRMED"]!="true" or
        not tokenChars(v["NTFY_TOPIC"],1,64):reject()
    result.auth=v["NTFY_ACCESS_TOKEN"]
    if result.auth.len notin 1..512:reject()
    for ch in result.auth:
      if ord(ch) notin 33..126:reject()
    result.url=baseUrl(v["NTFY_BASE_URL"],true) & "/" & v["NTFY_TOPIC"]

proc classifyPhone*(attempt:PhoneAttempt; status:int; body:string; retrySeconds:int):PhoneReceipt =
  if status==429:return receiptFor(attempt,phoneDeferred,if retrySeconds in 5..120:retrySeconds else:30)
  if status in [400,401,403,404,405,410,413,415]:return receiptFor(attempt,phoneRejected)
  if status==200:
    try:
      let node=strictJson(body,JsonLimits(bytes:16384,depth:16,nodes:4096,members:1024,stringBytes:16384))
      if node.kind==JObject:
        case attempt.provider
        of telegramProvider:
          if node.hasKey("ok") and node["ok"].kind==JBool and node["ok"].getBool():
            return receiptFor(attempt,phoneAccepted)
        of ntfyProvider:
          if node.hasKey("event") and node["event"].kind==JString and node["event"].getStr()=="message" and
              node.hasKey("id") and node["id"].kind==JString and node["id"].getStr().len>0:
            return receiptFor(attempt,phoneAccepted)
    except CatchableError:discard
  receiptFor(attempt,phoneUnknown)

proc postPhone*(attempt:PhoneAttempt; dest:PhoneDestination; deadline:int64):PhoneReceipt =
  attempt.validate()
  if attempt.provider!=dest.provider or dest.url.len==0:reject()
  let timeout=min(remainingMillis(deadline),int64(dest.timeoutSeconds)*1000)
  if timeout<=0:return receiptFor(attempt,phoneNotSent)
  let body=if attempt.provider==telegramProvider:
    $(%*{"chat_id":dest.chat,"text":attempt.message,"disable_web_page_preview":true})
  else:attempt.message
  var reply:RawPhoneReply
  let rc=lc_phone_post(dest.url.cstring,dest.auth.cstring,cint(ord(attempt.provider)),
    body.cstring,csize_t(body.len),clong(timeout),addr reply)
  if rc==1:return receiptFor(attempt,phoneNotSent)
  if rc!=0 or reply.body_len>csize_t(reply.body.len):return receiptFor(attempt,phoneUnknown)
  var raw=newString(int(reply.body_len))
  if raw.len>0:copyMem(addr raw[0],addr reply.body[0],raw.len)
  classifyPhone(attempt,int(reply.status),raw,int(reply.retry_seconds))

proc phoneSelfTest*():bool = lc_phone_fixture()!=0
