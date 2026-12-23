## Exact one-shot private notification protocol. No journal, D-Bus, paths,
## shell, network or credentials. An attempt is correlated to its durable
## occurrence digest and record revision; it is not a public capability.
import std/[json, unicode]
import "../labwc-appearance/bounded_json" as bounded
import ./identity

type
  ProviderReadiness* = enum providerReady,providerUnavailable,dndActive,dndUnknown
  NotificationResult* = enum notificationAccepted,notificationNotSent,notificationUnknown
  NotificationCommand* = object
    token*:string
    revision*:Revision
    title*,body*,urgency*:string
    allowDnd*:bool
  NotificationReceipt* = object
    token*:string
    revision*:Revision
    outcome*:NotificationResult
const
  NotificationWireLimit* = 64*1024
  Version = 1
  Limits = bounded.JsonLimits(bytes:NotificationWireLimit,depth:5,nodes:64,
    members:16,stringBytes:8192)

proc invalid() {.noreturn.} =
  raise newException(ValueError,"invalid private notification message")

proc token(value:string):string =
  if value.len!=64:invalid()
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}:invalid()
  value

proc textValue(value:string; minimum,maximum:int; multiline=false) =
  if value.len<minimum or value.len>maximum or validateUtf8(value) != -1:invalid()
  for ch in value:
    if (ord(ch)<32 or ord(ch)==127) and not (multiline and ch in {'\n','\t'}):
      invalid()

proc validate*(command:NotificationCommand) =
  discard token(command.token)
  if int64(command.revision)<=0:invalid()
  textValue(command.title,1,512)
  textValue(command.body,0,8192,true)
  if command.urgency notin ["low","normal","critical"]:invalid()

proc revisionValue(node:JsonNode):Revision =
  if node==nil or node.kind!=JInt or node.getBiggestInt()<=0:invalid()
  revision(int64(node.getBiggestInt()))

proc envelope(raw,kind:string; keys:openArray[string]):JsonNode =
  result = bounded.strictJson(raw,Limits)
  bounded.exactKeys(result,keys)
  if bounded.requireInt(result["schema_version"],Version,Version)!=Version or
      bounded.requireText(result["type"],1,32)!=kind:invalid()

proc packet(node:JsonNode):string =
  result = $node
  if result.len>NotificationWireLimit:invalid()

proc encodeReadiness*(value:ProviderReadiness):string =
  packet(%*{"schema_version":Version,"type":"readiness","status":ord(value)})

proc decodeReadiness*(raw:string):ProviderReadiness =
  let node = envelope(raw,"readiness",["schema_version","type","status"])
  ProviderReadiness(bounded.requireInt(node["status"],0,ord(high(ProviderReadiness))))

proc encodeNotification*(command:NotificationCommand):string =
  validate(command)
  packet(%*{"schema_version":Version,"type":"notify","token":command.token,
    "revision":int64(command.revision),"title":command.title,"body":command.body,
    "urgency":command.urgency,"allow_dnd":command.allowDnd})

proc decodeNotification*(raw:string):NotificationCommand =
  let node = envelope(raw,"notify",["schema_version","type","token","revision",
    "title","body","urgency","allow_dnd"])
  if node["body"].kind!=JString:invalid()
  result = NotificationCommand(token:token(bounded.requireText(node["token"],64,64)),
    revision:revisionValue(node["revision"]),title:bounded.requireText(node["title"],1,512),
    body:node["body"].getStr(),urgency:bounded.requireText(node["urgency"],1,16),
    allowDnd:bounded.requireBool(node["allow_dnd"]))
  validate(result)

proc receiptFor*(command:NotificationCommand; outcome:NotificationResult):NotificationReceipt =
  validate(command)
  NotificationReceipt(token:command.token,revision:command.revision,outcome:outcome)

proc encodeNotificationReceipt*(receipt:NotificationReceipt):string =
  discard token(receipt.token)
  if int64(receipt.revision)<=0:invalid()
  packet(%*{"schema_version":Version,"type":"notification-result","token":receipt.token,
    "revision":int64(receipt.revision),"outcome":ord(receipt.outcome)})

proc decodeNotificationReceipt*(raw:string):NotificationReceipt =
  let node = envelope(raw,"notification-result",["schema_version","type","token","revision","outcome"])
  NotificationReceipt(token:token(bounded.requireText(node["token"],64,64)),
    revision:revisionValue(node["revision"]),
    outcome:NotificationResult(bounded.requireInt(node["outcome"],0,ord(high(NotificationResult)))))

proc matches*(receipt:NotificationReceipt; command:NotificationCommand):bool =
  receipt.token==command.token and int64(receipt.revision)==int64(command.revision)
