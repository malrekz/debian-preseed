## Credential-free one-shot phone protocol. A readiness reply authorizes no
## effect. Only the coordinator may send the second, durable-fence permit.
import std/[json,unicode]
import "../labwc-appearance/bounded_json"
import "../labwc-appearance/sha256_identity"
import ./identity

type
  PhoneProvider* = enum telegramProvider,ntfyProvider
  PhoneOutcome* = enum phoneAccepted,phoneRejected,phoneDeferred,phoneNotSent,phoneUnknown
  PhoneAttempt* = object
    token*:string
    provider*:PhoneProvider
    revision*:Revision
    message*:string
  PhoneReceipt* = object
    fingerprint*:string
    outcome*:PhoneOutcome
    retrySeconds*:int

const PhoneWireLimit* = 65536
const limits=JsonLimits(bytes:PhoneWireLimit,depth:4,nodes:32,members:12,stringBytes:16384)
proc reject() {.noreturn.} = raise newException(ValueError,"invalid phone delivery protocol")

proc providerKey*(base:DeliveryKey; provider:PhoneProvider):DeliveryKey =
  ## Independently fenced effects for the same occurrence and generation.
  phoneDeliveryKey(base,ord(provider))

proc digestText(value:string):string =
  if value.len!=64:reject()
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}:reject()
  value

proc validate*(attempt:PhoneAttempt) =
  discard digestText(attempt.token)
  if int64(attempt.revision)<=0 or attempt.message.len notin 1..16384 or
      validateUtf8(attempt.message) != -1 or runeLen(attempt.message)>4096:reject()
  for ch in attempt.message:
    if (ord(ch)<32 and ch notin {'\n','\t'}) or ord(ch)==127:reject()

proc fingerprint*(attempt:PhoneAttempt):string =
  attempt.validate()
  sha256Hex("phone-attempt:1:" & attempt.token & ":" & $ord(attempt.provider) &
    ":" & $int64(attempt.revision) & ":" & $attempt.message.len & ":" & attempt.message)

proc envelope(raw,kind:string; keys:openArray[string]):JsonNode =
  result=strictJson(raw,limits)
  exactKeys(result,keys)
  discard requireInt(result["version"],1,1)
  if requireText(result["type"],1,32)!=kind:reject()

proc encodeAttempt*(attempt:PhoneAttempt):string =
  attempt.validate()
  result= $(%*{"version":1,"type":"prepare","token":attempt.token,
    "provider":ord(attempt.provider),"revision":int64(attempt.revision),"message":attempt.message})
  if result.len>PhoneWireLimit:reject()

proc decodeAttempt*(raw:string):PhoneAttempt =
  let n=envelope(raw,"prepare",["version","type","token","provider","revision","message"])
  if n["revision"].kind!=JInt or n["message"].kind!=JString:reject()
  result=PhoneAttempt(token:digestText(requireText(n["token"],64,64)),
    provider:PhoneProvider(requireInt(n["provider"],0,ord(high(PhoneProvider)))),
    revision:revision(int64(n["revision"].getBiggestInt())),message:n["message"].getStr())
  result.validate()

proc encodeReady*(attempt:PhoneAttempt; ready:bool):string =
  $(%*{"version":1,"type":"ready","fingerprint":attempt.fingerprint(),"ready":ready})

proc decodeReady*(raw:string; attempt:PhoneAttempt):bool =
  let n=envelope(raw,"ready",["version","type","fingerprint","ready"])
  if digestText(requireText(n["fingerprint"],64,64))!=attempt.fingerprint():reject()
  requireBool(n["ready"])

proc encodePermit*(attempt:PhoneAttempt):string =
  $(%*{"version":1,"type":"permit","fingerprint":attempt.fingerprint()})

proc verifyPermit*(raw:string; attempt:PhoneAttempt) =
  let n=envelope(raw,"permit",["version","type","fingerprint"])
  if digestText(requireText(n["fingerprint"],64,64))!=attempt.fingerprint():reject()

proc receiptFor*(attempt:PhoneAttempt; outcome:PhoneOutcome; retrySeconds=0):PhoneReceipt =
  if (outcome==phoneDeferred and retrySeconds notin 5..120) or
      (outcome!=phoneDeferred and retrySeconds!=0):reject()
  PhoneReceipt(fingerprint:attempt.fingerprint(),outcome:outcome,retrySeconds:retrySeconds)

proc encodeReceipt*(receipt:PhoneReceipt):string =
  discard digestText(receipt.fingerprint)
  if (receipt.outcome==phoneDeferred and receipt.retrySeconds notin 5..120) or
      (receipt.outcome!=phoneDeferred and receipt.retrySeconds!=0):reject()
  $(%*{"version":1,"type":"receipt","fingerprint":receipt.fingerprint,
    "outcome":ord(receipt.outcome),"retry_seconds":receipt.retrySeconds})

proc decodeReceipt*(raw:string; attempt:PhoneAttempt):PhoneReceipt =
  let n=envelope(raw,"receipt",["version","type","fingerprint","outcome","retry_seconds"])
  result=receiptFor(attempt,PhoneOutcome(requireInt(n["outcome"],0,ord(high(PhoneOutcome)))),
    requireInt(n["retry_seconds"],0,120))
  if digestText(requireText(n["fingerprint"],64,64))!=result.fingerprint:reject()
