## Durable linked-reminder preference projection. No clock, filesystem,
## calendar cache, provider credentials or network. A reconciled link is
## always awaiting a fresh resource observation before delivery.
import std/[json, options, unicode]
import "../labwc-appearance/bounded_json" as bounded
import ./identity

type
  LinkPlanKind* = enum preserveLink, replaceLink, retireLink
  LinkChannel* = object
    enabled*: bool
    leadMinutes*, repeatMinutes*: int
    consentAfter*:int64 # UTC lower bound; zero means no delivery authority.
  LinkSettings* = object
    # Digest of canonical temporal/recurrence semantics, not summary/body,
    # raw ICS bytes or server serialization. Supplied by the domain owner.
    scheduleDigest*: string
    timezone*,displayLabel*: string
    desktop*, phone*: LinkChannel
    sound*, allowDnd*: bool
    urgency*: string
    calix*:Option[CalixLocator]
    simpleSeries*:bool
  LinkPlan* = object
    case kind*: LinkPlanKind
    of replaceLink: settings*: LinkSettings
    else: discard
  LinkRecord* = object
    identity*: RemoteIdentity
    revision*: Revision
    accountGeneration*: Generation
    retired*: bool
    settings*: LinkSettings
    desktopGeneration*, phoneGeneration*: Generation
  LinkPreferences* = object
    expected*:Revision
    timezone*:string
    desktopEnabled*,phoneEnabled*,sound*,allowDnd*:bool
    desktopLead*,desktopRepeat*,phoneLead*,phoneRepeat*:int
    urgency*:string
  LinkedSlot* = object
    key*:DeliveryKey
    channel*:Channel
    provider*:int # -1 desktop, 0 Telegram, 1 ntfy.
    generation*:Generation
    slot*,expiresAt*:int64
  LinkedClaim* = object
    slot*:LinkedSlot
    revision*:Revision

const
  MaxLinks* = 500
  MaxLinkEpoch* = 253402300799'i64
  LinkedCatchupSeconds* = 120'i64
  LeadMinutes* = [0,5,10,15,30,60,120,180,240,300,360,720,1440]
  PhoneLeadMinutes* = [15,30,60,120,180,240,300,360,720,1440]
  PhoneIntervals* = [0,5,10,15,30,45,60]
  DesktopIntervals* = PhoneIntervals

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid calendar linked reminder projection")

proc validDigest(value: string) =
  if value.len != 64: invalid()
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}: invalid()

proc validate*(settings: LinkSettings) =
  validDigest(settings.scheduleDigest)
  if settings.calix.isSome:settings.calix.get().validate()
  if settings.displayLabel.len>512 or validateUtf8(settings.displayLabel) != -1:invalid()
  for ch in settings.displayLabel:
    if ord(ch)<32 or ord(ch)==127:invalid()
  if settings.timezone.len notin 1..128 or validateUtf8(settings.timezone) != -1: invalid()
  for ch in settings.timezone:
    if ch notin {'a'..'z','A'..'Z','0'..'9','/','_','-','+'}: invalid()
  for channel in [settings.desktop,settings.phone]:
    if channel.consentAfter notin 0'i64..MaxLinkEpoch:invalid()
  if settings.desktop.leadMinutes notin LeadMinutes or settings.desktop.repeatMinutes notin DesktopIntervals or
      settings.phone.leadMinutes notin PhoneLeadMinutes or
      settings.phone.repeatMinutes notin PhoneIntervals or
      settings.urgency notin ["low","normal","critical"]: invalid()
  # Full TZ/recurrence validity must be established by the domain adapter.
  # This is only the bounded persistent representation, not a fresh schedule.

proc channelJson(value: LinkChannel): JsonNode =
  %*{"enabled":value.enabled,"lead":value.leadMinutes,"repeat":value.repeatMinutes,
    "consent_after":value.consentAfter}

proc locatorJson*(locator:CalixLocator):JsonNode =
  locator.validate()
  %*{"calendar_id":locator.calendarId,"event_id":locator.eventId,"revision":int64(locator.revision)}

proc readLocator*(node:JsonNode):CalixLocator =
  bounded.exactKeys(node,["calendar_id","event_id","revision"])
  for field in ["calendar_id","event_id","revision"]:
    if node[field].kind!=JInt or node[field].getBiggestInt()<=0:invalid()
  result=CalixLocator(calendarId:int64(node["calendar_id"].getBiggestInt()),eventId:int64(node["event_id"].getBiggestInt()),revision:revision(int64(node["revision"].getBiggestInt())))
  result.validate()

proc validateLinkSource*(target:RemoteIdentity; settings:LinkSettings) =
  if settings.simpleSeries and target.isDeviceLinkedIdentity:invalid()
  if target.isCalixIdentity:
    target.validateCalixIdentity()
    if settings.calix.isNone:invalid()
  elif settings.calix.isSome:invalid()

proc settingsJson*(value: LinkSettings): JsonNode =
  validate(value)
  result = %*{"schedule_digest":value.scheduleDigest,"timezone":value.timezone,
     "display_label":value.displayLabel,"desktop":channelJson(value.desktop),"phone":channelJson(value.phone),
     "sound":value.sound,"allow_dnd":value.allowDnd,"urgency":value.urgency}
  if value.calix.isSome:result["calix"]=locatorJson(value.calix.get())
  if value.simpleSeries:result["simple_series"]= %true

proc readChannel(node: JsonNode): LinkChannel =
  bounded.exactKeys(node, ["enabled","lead","repeat","consent_after"])
  if node["consent_after"].kind!=JInt or node["consent_after"].getBiggestInt() notin 0'i64..MaxLinkEpoch:invalid()
  LinkChannel(enabled:bounded.requireBool(node["enabled"]),
    leadMinutes:bounded.requireInt(node["lead"],0,1440),
    repeatMinutes:bounded.requireInt(node["repeat"],0,60),
    consentAfter:int64(node["consent_after"].getBiggestInt()))

proc readSettings*(node: JsonNode): LinkSettings =
  var keys= @["schedule_digest","timezone","display_label","desktop","phone","sound","allow_dnd","urgency"]
  if node.hasKey("calix"):keys.add("calix")
  if node.hasKey("simple_series"):keys.add("simple_series")
  bounded.exactKeys(node,keys)
  result = LinkSettings(scheduleDigest:bounded.requireText(node["schedule_digest"],64,64),
    timezone:bounded.requireText(node["timezone"],1,128),
    displayLabel:bounded.requireText(node["display_label"],0,512),
    desktop:readChannel(node["desktop"]),phone:readChannel(node["phone"]),
    sound:bounded.requireBool(node["sound"]),allowDnd:bounded.requireBool(node["allow_dnd"]),
    urgency:bounded.requireText(node["urgency"],1,16))
  if node.hasKey("calix"):result.calix=some(readLocator(node["calix"]))
  if node.hasKey("simple_series"):result.simpleSeries=bounded.requireBool(node["simple_series"])
  validate(result)

proc planJson*(plan: LinkPlan): JsonNode =
  case plan.kind
  of preserveLink: %*{"kind":"preserve"}
  of retireLink: %*{"kind":"retire"}
  of replaceLink: %*{"kind":"replace","settings":settingsJson(plan.settings)}

proc readPlan*(node: JsonNode): LinkPlan =
  if node == nil or node.kind != JObject or not node.hasKey("kind"): invalid()
  case bounded.requireText(node["kind"],1,16)
  of "preserve":
    bounded.exactKeys(node,["kind"])
    LinkPlan(kind:preserveLink)
  of "retire":
    bounded.exactKeys(node,["kind"])
    LinkPlan(kind:retireLink)
  of "replace":
    bounded.exactKeys(node,["kind","settings"])
    LinkPlan(kind:replaceLink,settings:readSettings(node["settings"]))
  else: invalid()

proc sameIdentity(a,b:RemoteIdentity): bool =
  string(nonRecurringOccurrence(a)) == string(nonRecurringOccurrence(b))

proc projectLink*(prior: Option[LinkRecord]; identity: RemoteIdentity;
                  authGeneration: Generation; plan: LinkPlan;
                  expected, committedRevision: Revision): Option[LinkRecord] =
  ## Only the coordinator constructs this plan after domain and local intent
  ## validation. Preserve delivery generation for metadata-only edits and
  ## DND/sound/urgency changes. Explicit new consent or schedule changes
  ## advance the affected channel's generation.
  discard nonRecurringOccurrence(identity)
  discard generation(int64(authGeneration))
  discard planJson(plan)
  if plan.kind==replaceLink:validateLinkSource(identity,plan.settings)
  if int64(committedRevision) <= int64(expected): invalid()
  if prior.isSome:
    let old = prior.get()
    validateLinkSource(old.identity,old.settings)
    if int64(old.revision) != int64(expected) or not sameIdentity(old.identity,identity) or
        int64(old.accountGeneration) != int64(authGeneration): invalid()
  elif int64(expected) != 0: invalid()
  case plan.kind
  of preserveLink:
    if prior.isNone: return none(LinkRecord)
    var next = prior.get()
    next.revision = committedRevision
    some(next)
  of retireLink:
    if prior.isNone: return none(LinkRecord)
    var next = prior.get()
    next.settings.desktop.enabled = false
    next.settings.phone.enabled = false
    next.retired = true
    next.revision = committedRevision
    some(next)
  of replaceLink:
    var next = LinkRecord(identity:identity,revision:committedRevision,
      accountGeneration:authGeneration,settings:plan.settings,
      desktopGeneration:generation(1),phoneGeneration:generation(1))
    if prior.isSome:
      let old = prior.get()
      let changedSchedule = old.settings.scheduleDigest != next.settings.scheduleDigest or
        old.settings.timezone != next.settings.timezone
      next.desktopGeneration = old.desktopGeneration
      next.phoneGeneration = old.phoneGeneration
      if changedSchedule or old.settings.desktop != next.settings.desktop or old.retired:
        next.desktopGeneration = nextGeneration(old.desktopGeneration)
      if changedSchedule or old.settings.phone != next.settings.phone or old.retired:
        next.phoneGeneration = nextGeneration(old.phoneGeneration)
    some(next)

proc slotAt*(record:LinkRecord; epoch,now:int64; channel:Channel;
             provider = -1):Option[LinkedSlot] =
  ## Only the latest eligible slot, never a backlog or zero-cutoff consent.
  if record.retired or epoch notin 0'i64..MaxLinkEpoch or now notin 0'i64..MaxLinkEpoch:return
  if (channel==desktopChannel and provider != -1) or
      (channel==phoneChannel and provider notin 0..1):invalid()
  let preference=if channel==desktopChannel:record.settings.desktop else:record.settings.phone
  let gen=if channel==desktopChannel:record.desktopGeneration else:record.phoneGeneration
  if not preference.enabled or preference.consentAfter<=0:return
  validate(record.settings)
  if epoch<int64(preference.leadMinutes)*60:return
  let first=epoch-int64(preference.leadMinutes)*60
  let interval=int64(preference.repeatMinutes)*60
  if now<first or now>epoch+LinkedCatchupSeconds:return
  let slot=if interval==0:first else:first+((min(now,epoch)-first) div interval)*interval
  if slot<preference.consentAfter or now-slot>LinkedCatchupSeconds:return
  var expires=min(MaxLinkEpoch,min(epoch+LinkedCatchupSeconds+1,slot+LinkedCatchupSeconds+1))
  if interval>0 and slot+interval<=epoch:expires=min(expires,slot+interval)
  if expires<=now:return
  let occurrence=if record.identity.isDeviceLinkedIdentity:localCalendarOccurrence(record.identity,epoch)
                 elif record.settings.simpleSeries:recurringOccurrence(record.identity,TemporalIdentity(kind:utcInstant,original: $epoch))
                 else:nonRecurringOccurrence(record.identity)
  let base=deliveryKey(occurrence,slot,channel,gen)
  let key=if channel==phoneChannel:phoneDeliveryKey(base,provider) else:base
  some(LinkedSlot(key:key,channel:channel,provider:provider,generation:gen,slot:slot,expiresAt:expires))

proc nextSlotAt*(record:LinkRecord; epoch,now:int64; channel:Channel):Option[int64] =
  if record.retired or epoch notin 0'i64..MaxLinkEpoch or now notin 0'i64..MaxLinkEpoch:return
  let preference=if channel==desktopChannel:record.settings.desktop else:record.settings.phone
  if not preference.enabled or preference.consentAfter<=0:return
  validate(record.settings)
  if epoch<int64(preference.leadMinutes)*60:return
  let first=epoch-int64(preference.leadMinutes)*60
  let after=max(now+1,preference.consentAfter)
  let interval=int64(preference.repeatMinutes)*60
  if first>=after:return some(first)
  if interval==0 or after>epoch:return
  let delta=after-first
  let slot=first+((delta+interval-1) div interval)*interval
  if slot<=epoch:some(slot) else:none(int64)

proc validate*(prefs:LinkPreferences) =
  discard revision(int64(prefs.expected))
  validate(LinkSettings(scheduleDigest:"0000000000000000000000000000000000000000000000000000000000000000",
    timezone:prefs.timezone,desktop:LinkChannel(enabled:prefs.desktopEnabled,leadMinutes:prefs.desktopLead,repeatMinutes:prefs.desktopRepeat),
    phone:LinkChannel(enabled:prefs.phoneEnabled,leadMinutes:prefs.phoneLead,repeatMinutes:prefs.phoneRepeat),
    sound:prefs.sound,allowDnd:prefs.allowDnd,urgency:prefs.urgency))

proc preferences*(record:Option[LinkRecord]):LinkPreferences =
  if record.isNone:
    return LinkPreferences(expected:revision(0),timezone:"UTC",desktopLead:5,phoneLead:15,urgency:"normal")
  let link=record.get()
  LinkPreferences(expected:link.revision,timezone:link.settings.timezone,
    desktopEnabled:not link.retired and link.settings.desktop.enabled,
    phoneEnabled:not link.retired and link.settings.phone.enabled,
    desktopLead:link.settings.desktop.leadMinutes,desktopRepeat:link.settings.desktop.repeatMinutes,
    phoneLead:link.settings.phone.leadMinutes,
    phoneRepeat:link.settings.phone.repeatMinutes,sound:link.settings.sound,
    allowDnd:link.settings.allowDnd,urgency:link.settings.urgency)

proc preferencesJson*(prefs:LinkPreferences):JsonNode =
  prefs.validate()
  %*{"expected":int64(prefs.expected),"timezone":prefs.timezone,"desktop":prefs.desktopEnabled,
    "phone":prefs.phoneEnabled,"desktop_lead":prefs.desktopLead,"desktop_repeat":prefs.desktopRepeat,
    "phone_lead":prefs.phoneLead,
    "phone_repeat":prefs.phoneRepeat,"sound":prefs.sound,"allow_dnd":prefs.allowDnd,"urgency":prefs.urgency}

proc readPreferences*(node:JsonNode):LinkPreferences =
  bounded.exactKeys(node,["expected","timezone","desktop","phone","desktop_lead","desktop_repeat","phone_lead",
    "phone_repeat","sound","allow_dnd","urgency"])
  if node["expected"].kind!=JInt:invalid()
  result=LinkPreferences(expected:revision(int64(node["expected"].getBiggestInt())),
    timezone:bounded.requireText(node["timezone"],1,128),
    desktopEnabled:bounded.requireBool(node["desktop"]),phoneEnabled:bounded.requireBool(node["phone"]),
    desktopLead:bounded.requireInt(node["desktop_lead"],0,1440),
    desktopRepeat:bounded.requireInt(node["desktop_repeat"],0,60),
    phoneLead:bounded.requireInt(node["phone_lead"],0,1440),
    phoneRepeat:bounded.requireInt(node["phone_repeat"],0,60),
    sound:bounded.requireBool(node["sound"]),allowDnd:bounded.requireBool(node["allow_dnd"]),
    urgency:bounded.requireText(node["urgency"],1,16))
  result.validate()

proc consentForSchedule*(digest,title,zoneName:string; epoch:int64; prior:Option[LinkRecord];
                  desktop,phone:LinkChannel; sound,allowDnd:bool; urgency:string;
                  now:int64):LinkPlan =
  ## No UI-supplied digest, cutoffs or generation authority. Preserve the
  ## existing cutoff on metadata/sound/DND-only edits, require new consent
  ## for changed schedule, lead, interval or enabled state.
  if now notin 1'i64..MaxLinkEpoch or epoch<now:invalid()
  var settings=LinkSettings(scheduleDigest:digest,timezone:zoneName,displayLabel:title,
    desktop:desktop,phone:phone,sound:sound,allowDnd:allowDnd,urgency:urgency)
  proc cutoff(channel:LinkChannel; old:LinkChannel; preserve:bool):int64 =
    if not channel.enabled:return 0
    if preserve and old.enabled and old.consentAfter>0 and
        old.leadMinutes==channel.leadMinutes and old.repeatMinutes==channel.repeatMinutes:
      return old.consentAfter
    if now==MaxLinkEpoch:invalid()
    now+1
  let preserve=prior.isSome and not prior.get().retired and
    prior.get().settings.scheduleDigest==digest and prior.get().settings.timezone==zoneName
  let old=if prior.isSome:prior.get().settings else:LinkSettings()
  settings.desktop.consentAfter=cutoff(desktop,old.desktop,preserve)
  settings.phone.consentAfter=cutoff(phone,old.phone,preserve)
  settings.validate()
  LinkPlan(kind:replaceLink,settings:settings)

proc wantsDelivery*(prefs:LinkPreferences):bool = prefs.desktopEnabled or prefs.phoneEnabled

proc channelPlan*(digest,title:string; epoch:int64; prior:Option[LinkRecord];
                  prefs:LinkPreferences; now:int64):LinkPlan =
  prefs.validate()
  consentForSchedule(digest,title,prefs.timezone,epoch,prior,
    LinkChannel(enabled:prefs.desktopEnabled,leadMinutes:prefs.desktopLead,repeatMinutes:prefs.desktopRepeat),
    LinkChannel(enabled:prefs.phoneEnabled,leadMinutes:prefs.phoneLead,repeatMinutes:prefs.phoneRepeat),
    prefs.sound,prefs.allowDnd,prefs.urgency,now)
