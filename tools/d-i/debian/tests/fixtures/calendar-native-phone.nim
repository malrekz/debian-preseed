import std/strutils
import ../../scripts/native/calendar/[phone_wire,phone_policy,phone_main,identity]

template rejects(body:untyped) =
  block:
    var rejected=false
    try:body
    except CatchableError:rejected=true
    doAssert rejected

let policy= "LABWC_PLANS_ENABLED='true'\n" &
  "LABWC_PLANS_TELEGRAM_ENABLED='true'\n" &
  "LABWC_PLANS_TELEGRAM_API_BASE='https://example.invalid:8443'\n" &
  "LABWC_PLANS_TELEGRAM_API_KEY='12345:abcdefghijklmnopqrst'\n" &
  "LABWC_PLANS_TELEGRAM_CHAT_ID='-123'\n" &
  "LABWC_PLANS_NTFY_ENABLED='true'\n" &
  "LABWC_PLANS_NTFY_BASE_URL='https://example.invalid/notify'\n" &
  "LABWC_PLANS_NTFY_TOPIC='fixture'\n" &
  "LABWC_PLANS_NTFY_ACCESS_TOKEN='fixture-token'\n" &
  "LABWC_PLANS_NTFY_READER_ACCESS_CONFIRMED='true'\n"
discard decodePolicy(policy).destination(telegramProvider)
discard decodePolicy(policy & "LABWC_PLANS_HTTP_TIMEOUT_SECONDS='120'\n").destination(ntfyProvider)
rejects:discard decodePolicy(policy & "LABWC_PLANS_ENABLED='true'\n")
rejects:discard decodePolicy(policy & "LABWC_PLANS_HTTP_TIMEOUT_SECONDS='0'\n")
rejects:discard decodePolicy(policy.replace("ACCESS_CONFIRMED='true'","ACCESS_CONFIRMED='false'")).destination(ntfyProvider)
rejects:discard decodePolicy(policy.replace("https://example.invalid:8443","https://user@example.invalid")).destination(telegramProvider)
rejects:discard decodePolicy(policy.replace("/notify","/../notify")).destination(ntfyProvider)
let a=PhoneAttempt(token:repeat('a',64),provider:telegramProvider,revision:revision(1),message:"Hej\nWorld")
doAssert decodeAttempt(encodeAttempt(a)).fingerprint()==a.fingerprint()
doAssert decodeReady(encodeReady(a,true),a)
verifyPermit(encodePermit(a),a)
var other=a
other.provider=ntfyProvider
rejects:verifyPermit(encodePermit(a),other)
doAssert string(providerKey(DeliveryKey("occurrence"),telegramProvider))!=string(providerKey(DeliveryKey("occurrence"),ntfyProvider))
doAssert decodeReceipt(encodeReceipt(classifyPhone(a,200,"{\"ok\":true}",0)),a).outcome==phoneAccepted
doAssert classifyPhone(a,200,"{\"ok\":true,\"ok\":false}",0).outcome==phoneUnknown
doAssert classifyPhone(other,200,"{\"event\":\"message\",\"id\":\"fixture\"}",0).outcome==phoneAccepted
doAssert classifyPhone(a,429,"",0).retrySeconds==30
doAssert classifyPhone(a,403,"",0).outcome==phoneRejected
doAssert classifyPhone(a,302,"",0).outcome==phoneUnknown
doAssert phoneSelfTest()
doAssert phoneMain(@["invalid"])==64

# Providers are independent; disabled or unconfigured channels never admit a POST.
let ntfyOnly=decodePolicy(policy.replace("TELEGRAM_ENABLED='true'","TELEGRAM_ENABLED='false'"))
discard ntfyOnly.destination(ntfyProvider)
rejects:discard ntfyOnly.destination(telegramProvider)
let telegramOnly=decodePolicy(policy.replace("NTFY_ENABLED='true'","NTFY_ENABLED='false'"))
discard telegramOnly.destination(telegramProvider)
rejects:discard telegramOnly.destination(ntfyProvider)
rejects:discard decodePolicy(policy.replace("NTFY_TOPIC='fixture'","NTFY_TOPIC=''")).destination(ntfyProvider)
rejects:discard decodePolicy(policy.replace("NTFY_ACCESS_TOKEN='fixture-token'","NTFY_ACCESS_TOKEN=''")).destination(ntfyProvider)
