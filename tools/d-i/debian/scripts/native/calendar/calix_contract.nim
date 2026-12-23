## Private Calix worker protocol. The coordinator alone owns durable consent
## and commit permits. A prepared SQLite transaction cannot commit on EOF.
import std/[json,options]
import "../labwc-appearance/bounded_json" as bounded
import "../labwc-appearance/sha256_identity"
import ./[identity,presentation,ui_contract,local_link_schedule]

const
  CalixMutationVerbs* = {remoteCreateView,editMetadataView,remoteChangeView}
  Limits=bounded.JsonLimits(bytes:UiRequestLimit,depth:8,nodes:128,members:32,stringBytes:16384)

type
  CalixSnapshot* = object
    id*:OperationId
    token*:RowToken
    locator*:CalixLocator
    prior*:Revision
    form*:RemoteForm
    zone*:string
  CalixProbe* = object
    id*:OperationId
    token*:RowToken
    locator*:CalixLocator

proc refuse() {.noreturn.} = raise newException(ValueError,"invalid private Calix frame")

proc encodeSnapshot*(snapshot:CalixSnapshot):string =
  discard operationId(string(snapshot.id))
  discard rowToken(string(snapshot.token))
  snapshot.locator.validate()
  snapshot.form.validate(eventKind)
  if int64(snapshot.prior)<0 or (snapshot.zone.len!=0 and not validZoneName(snapshot.zone)):refuse()
  result = $(%*{"version":1,"type":"calix-snapshot","id":string(snapshot.id),
    "token":string(snapshot.token),"locator":locatorJson(snapshot.locator),
    "prior":int64(snapshot.prior),"form":remoteFormJson(snapshot.form),"zone":snapshot.zone})
  if result.len>UiRequestLimit:refuse()

proc decodeSnapshot*(raw:string; id:OperationId):CalixSnapshot =
  let node=bounded.strictJson(raw,Limits)
  bounded.exactKeys(node,["version","type","id","token","locator","prior","form","zone"])
  discard bounded.requireInt(node["version"],1,1)
  if bounded.requireText(node["type"],14,14)!="calix-snapshot" or
      bounded.requireText(node["id"],32,32)!=string(id) or
      node["prior"].kind!=JInt or node["prior"].getBiggestInt()<0:refuse()
  result=CalixSnapshot(id:id,token:rowToken(bounded.requireText(node["token"],32,32)),
    locator:readLocator(node["locator"]),prior:revision(int64(node["prior"].getBiggestInt())),
    form:readRemoteForm(node["form"]),zone:bounded.requireText(node["zone"],0,128))
  discard encodeSnapshot(result)

proc matches*(snapshot:CalixSnapshot; probe:CalixProbe):bool =
  string(snapshot.id)==string(probe.id) and string(snapshot.token)==string(probe.token) and
    snapshot.locator.calendarId==probe.locator.calendarId and snapshot.locator.eventId==probe.locator.eventId and
    int64(snapshot.locator.revision)==int64(probe.locator.revision) and int64(snapshot.prior)==int64(probe.locator.revision)

proc validateReady*(request:ViewRequest; snapshot:CalixSnapshot) =
  if request.source!=calixCalendar or request.scope!=eventsView or string(snapshot.id)!=string(request.id):refuse()
  case request.verb
  of remoteCreateView:
    if int64(snapshot.prior)!=0 or snapshot.form!=request.remoteForm:refuse()
  of editMetadataView:
    if string(snapshot.token)!=string(request.editToken) or int64(snapshot.prior)!=int64(request.editRevision) or
        request.scheduleForm.isNone or snapshot.form!=request.scheduleForm.get():refuse()
  of remoteChangeView:
    if request.change!=cancelItem or string(snapshot.token)!=string(request.changeToken) or
        int64(snapshot.prior)!=int64(request.changeRevision) or int64(snapshot.locator.revision)!=int64(snapshot.prior):refuse()
  else:refuse()

proc calixFingerprint*(request:ViewRequest; snapshot:CalixSnapshot):string =
  validateReady(request,snapshot)
  let command=encodeRequest(request)
  let ready=encodeSnapshot(snapshot)
  sha256Hex("calix-commit:1:" & $command.len & ":" & command & ready)

proc calixPermit*(request:ViewRequest; snapshot:CalixSnapshot):string =
  $(%*{"version":1,"type":"calix-permit","id":string(request.id),
    "fingerprint":calixFingerprint(request,snapshot)})

proc encodeProbe*(probe:CalixProbe):string =
  discard operationId(string(probe.id))
  discard rowToken(string(probe.token))
  $(%*{"version":1,"type":"calix-verify","id":string(probe.id),
    "token":string(probe.token),"locator":locatorJson(probe.locator)})

proc decodeProbe*(raw:string):CalixProbe =
  let node=bounded.strictJson(raw,Limits)
  bounded.exactKeys(node,["version","type","id","token","locator"])
  discard bounded.requireInt(node["version"],1,1)
  if bounded.requireText(node["type"],12,12)!="calix-verify":refuse()
  CalixProbe(id:operationId(bounded.requireText(node["id"],32,32)),
    token:rowToken(bounded.requireText(node["token"],32,32)),locator:readLocator(node["locator"]))

proc calixConsentPlan*(snapshot:CalixSnapshot; prefs:LinkPreferences;
                       prior:Option[LinkRecord]; now:int64):LinkPlan =
  if not prefs.wantsDelivery:return LinkPlan(kind:retireLink)
  # Calix DATE fields represent the system zone's midnight, not a floating
  # date in an arbitrarily selected reminder timezone.
  if snapshot.form.start.len==8 and (snapshot.zone.len==0 or prefs.timezone!=snapshot.zone):refuse()
  result=localFormPlan(calixIdentity(string(snapshot.token)),snapshot.form,prefs,prior,now)
  if result.kind==replaceLink:result.settings.calix=some(snapshot.locator)
