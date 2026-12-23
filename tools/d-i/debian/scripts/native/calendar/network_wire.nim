## Coordinator/network private contract, independent of wallet, libical,
## HTTP and UI. URLs are canonical internal identities, never a UI capability.
import std/[json,options,unicode,sets,strutils]
import "../labwc-appearance/bounded_json"
import ./[identity,dav_origin,mutation_contract,remote_form,dav_protocol,popup_model,popup_projection]

type
  NetworkAction* = enum accountQuery,collectionQuery,itemsQuery,itemQuery,mutationQuery,catalogQuery,rangeQuery,popupCatalogQuery
  NetworkRequest* = object
    id*:OperationId
    action*:NetworkAction
    account*:string
    accountGeneration*:Generation
    kind*:CalendarKind
    collection*,resource*,uid*,etag*:string
    mutation*:MutationAction
    rangeStart*,rangeEnd*,displayZone*:string
    summary*,description*,location*:Option[string]
    form*:Option[RemoteForm]
    confirmSeries*:bool
  CollectionProjection* = object
    url*,name*:string
    readable*,creatable*:bool
  ItemProjection* = object
    identity*:RemoteIdentity
    etag*,title*,description*,location*,status*,start*,finish*,due*:string
    startTzid*,finishTzid*,dueTzid*:string
    recurring*,readOnly*:bool
    scheduleRecurrence*:string # Empty unless the full schedule can be safely edited.
  NetworkReply* = object
    id*:OperationId
    action*:NetworkAction
    account*:string
    outcome*:DavOutcome
    collections*:seq[CollectionProjection]
    items*:seq[ItemProjection]
    omitted*:int
    occurrences*:seq[Occurrence]
    popupCompleteness*:Completeness

const NetworkRequestLimit* = 256*1024
const NetworkReplyLimit* = 4*1024*1024
const RequestLimits=JsonLimits(bytes:NetworkRequestLimit,depth:8,nodes:96,members:32,stringBytes:16384)
const ReplyLimits=JsonLimits(bytes:NetworkReplyLimit,depth:8,nodes:20000,members:500,stringBytes:16384)
proc reject() {.noreturn.}=raise newException(ValueError,"invalid private calendar network message")

proc textField(value:string; limit:int; multiline=false):string =
  if value.len>limit or validateUtf8(value) != -1:reject()
  for ch in value:
    if (ord(ch)<32 and not (multiline and ch in {'\n','\t'})) or ord(ch)==127:reject()
  value

proc canonicalCollection(value:string):DavUrl =
  let slash=value.find('/',8)
  if slash<0:reject()
  result=collectionUrl(parseOrigin(value[0..<slash]),value)
  if urlText(result)!=value:reject()

proc targetIdentity*(request:NetworkRequest):RemoteIdentity =
  result=RemoteIdentity(account:accountId(request.account),collection:collectionId(request.collection),
    resource:resourceId(request.resource),uid:calendarUid(request.uid),kind:request.kind)
  if urlText(resourceIn(canonicalCollection(request.collection),request.resource))!=request.resource:reject()

proc validate*(request:NetworkRequest) =
  discard operationId(string(request.id))
  discard generation(int64(request.accountGeneration))
  if request.action==accountQuery:
    if request.account.len!=0:reject()
  elif request.action notin {catalogQuery,popupCatalogQuery} or request.account.len!=0:
    discard accountId(request.account)
  # An empty catalog account selects only the enrolled identity, bound
  # inside the trusted network role before any discovery or wallet access.
  if request.action in {itemsQuery,itemQuery,mutationQuery,rangeQuery}:discard canonicalCollection(request.collection)
  elif request.collection.len!=0:reject()
  if request.action in {itemQuery,mutationQuery}:discard request.targetIdentity()
  elif request.resource.len!=0 or request.uid.len!=0:reject()
  if request.action in {rangeQuery,popupCatalogQuery}:
    if request.rangeStart.len!=10 or request.rangeEnd.len!=10:
      reject()
    let first=parseCivilDate(request.rangeStart)
    let last=parseCivilDate(request.rangeEnd)
    if first>=last:reject()
    if request.action==popupCatalogQuery and daysBetween(first,last)>44:reject()
    if request.action==popupCatalogQuery and request.kind!=eventKind:reject()
    discard displayZone(request.displayZone)
  elif request.rangeStart.len!=0 or request.rangeEnd.len!=0 or request.displayZone.len!=0:
    reject()
  let hasPatch=request.summary.isSome or request.description.isSome or request.location.isSome
  if request.action!=mutationQuery:
    if request.etag.len!=0 or hasPatch or request.form.isSome or request.confirmSeries or
        request.mutation!=createCalendarItem:reject()
  else:
    if request.mutation==createCalendarItem:
      if request.etag!="*" or hasPatch or request.form.isNone or request.confirmSeries:reject()
      request.form.get().validate(request.kind)
    else:
      if not strongEtag(request.etag):reject()
      if request.mutation==editCalendarMetadata:
        if request.form.isSome:
          if hasPatch or not request.confirmSeries:reject()
          request.form.get().validate(request.kind)
        elif not hasPatch:reject()
        if request.summary.isSome and textField(request.summary.get(),1024).len==0:reject()
        if request.description.isSome:discard textField(request.description.get(),16384,true)
        if request.location.isSome:discard textField(request.location.get(),4096,true)
      elif hasPatch or request.form.isSome:reject()
      if request.mutation==completeCalendarTask and (request.kind!=taskKind or request.confirmSeries):reject()

proc optionalText(node:JsonNode; limit:int; multiline=false):Option[string] =
  if node.kind==JNull:return none(string)
  if node.kind!=JString:reject()
  some(textField(node.getStr(),limit,multiline))

proc mandatoryText(node:JsonNode; limit:int; multiline=false):string =
  if node.kind!=JString:reject()
  textField(node.getStr(),limit,multiline)

proc textNode(value:Option[string]):JsonNode =
  if value.isSome: %value.get() else:newJNull()

proc formNode(form:Option[RemoteForm]):JsonNode =
  if form.isNone:return newJNull()
  let f=form.get()
  result= %*{"summary":f.summary,"description":f.description,"location":f.location,
    "start":f.start,"finish":f.finish,"due":f.due}
  if f.recurrence!=remoteOnce:result["recurrence"] = %remoteRecurrenceText(f.recurrence)

proc readForm(node:JsonNode):Option[RemoteForm] =
  if node.kind==JNull:return none(RemoteForm)
  if node.kind==JObject and node.hasKey("recurrence"):
    exactKeys(node,["summary","description","location","start","finish","due","recurrence"])
  else:exactKeys(node,["summary","description","location","start","finish","due"])
  some(RemoteForm(summary:requireText(node["summary"],1,1024),
    description:mandatoryText(node["description"],16384,true),
    location:mandatoryText(node["location"],4096,true),
    start:requireText(node["start"],0,16),finish:requireText(node["finish"],0,16),
    due:requireText(node["due"],0,16),
    recurrence:(if node.hasKey("recurrence"):parseRemoteRecurrence(requireText(node["recurrence"],1,7)) else:remoteOnce)))

proc encodeNetworkRequest*(request:NetworkRequest):string =
  request.validate()
  result= $(%*{"version":1,"id":string(request.id),"action":ord(request.action),
    "account":request.account,"generation":int64(request.accountGeneration),"kind":ord(request.kind),
    "collection":request.collection,"resource":request.resource,"uid":request.uid,"etag":request.etag,
    "mutation":ord(request.mutation),"range_start":request.rangeStart,"range_end":request.rangeEnd,
    "display_zone":request.displayZone,"summary":textNode(request.summary),
    "description":textNode(request.description),"location":textNode(request.location),
    "form":formNode(request.form),"confirm_series":request.confirmSeries})
  if result.len>NetworkRequestLimit:reject()

proc decodeNetworkRequest*(raw:string):NetworkRequest =
  let n=strictJson(raw,RequestLimits)
  exactKeys(n,["version","id","action","account","generation","kind","collection","resource","uid",
    "etag","mutation","range_start","range_end","display_zone","summary","description","location","form","confirm_series"])
  discard requireInt(n["version"],1,1)
  if n["generation"].kind!=JInt:reject()
  result=NetworkRequest(id:operationId(requireText(n["id"],32,32)),
    action:NetworkAction(requireInt(n["action"],0,ord(high(NetworkAction)))),
    account:requireText(n["account"],0,32),accountGeneration:generation(int64(n["generation"].getBiggestInt())),
    kind:CalendarKind(requireInt(n["kind"],0,ord(high(CalendarKind)))),
    collection:requireText(n["collection"],0,4096),resource:requireText(n["resource"],0,4096),
    uid:requireText(n["uid"],0,4096),etag:requireText(n["etag"],0,258),
    mutation:MutationAction(requireInt(n["mutation"],0,ord(high(MutationAction)))),
    rangeStart:requireText(n["range_start"],0,10),rangeEnd:requireText(n["range_end"],0,10),
    displayZone:requireText(n["display_zone"],0,128),
    summary:optionalText(n["summary"],1024),description:optionalText(n["description"],16384,true),
    location:optionalText(n["location"],4096,true),form:readForm(n["form"]),
    confirmSeries:requireBool(n["confirm_series"]))
  result.validate()

proc itemNode(item:ItemProjection):JsonNode =
  let i=item.identity
  result= %*{"account":string(i.account),"collection":string(i.collection),"resource":string(i.resource),
    "uid":string(i.uid),"kind":ord(i.kind),"etag":item.etag,"title":item.title,
    "description":item.description,"location":item.location,"status":item.status,
    "start":item.start,"finish":item.finish,"due":item.due,"start_tzid":item.startTzid,
    "finish_tzid":item.finishTzid,"due_tzid":item.dueTzid,"recurring":item.recurring,"read_only":item.readOnly}
  if item.scheduleRecurrence.len!=0:result["schedule_recurrence"]= %item.scheduleRecurrence

proc encodeNetworkReply*(reply:NetworkReply):string =
  var collections=newJArray()
  for c in reply.collections:
    collections.add(%*{"url":c.url,"name":c.name,"readable":c.readable,"creatable":c.creatable})
  var items=newJArray()
  for item in reply.items:items.add(itemNode(item))
  var node = %*{"version":1,"id":string(reply.id),"action":ord(reply.action),"account":reply.account,
    "outcome":ord(reply.outcome),"collections":collections,"items":items,"omitted":reply.omitted}
  if reply.action==popupCatalogQuery:
    if reply.occurrences.len>MaxRows:reject()
    var occurrences=newJArray()
    for occurrence in reply.occurrences:occurrences.add(occurrenceNode(occurrence))
    node["occurrences"]=occurrences
    node["completeness"]= %completenessText(reply.popupCompleteness)
  elif reply.occurrences.len!=0:reject()
  result = $node
  if result.len>NetworkReplyLimit:reject()

proc decodeNetworkReply*(raw:string; request:NetworkRequest):NetworkReply =
  request.validate()
  let n=strictJson(raw,ReplyLimits)
  if request.action==popupCatalogQuery:
    exactKeys(n,["version","id","action","account","outcome","collections","items","omitted","occurrences","completeness"])
  else:
    exactKeys(n,["version","id","action","account","outcome","collections","items","omitted"])
  discard requireInt(n["version"],1,1)
  result=NetworkReply(id:operationId(requireText(n["id"],32,32)),
    action:NetworkAction(requireInt(n["action"],0,ord(high(NetworkAction)))),
    account:requireText(n["account"],0,32),
    outcome:DavOutcome(requireInt(n["outcome"],0,ord(high(DavOutcome)))),
    omitted:requireInt(n["omitted"],0,500))
  if string(result.id)!=string(request.id) or result.action!=request.action:reject()
  requireArray(n["collections"],0,64)
  requireArray(n["items"],0,500)
  let discoverAccount=request.action==accountQuery or
    (request.action in {catalogQuery,popupCatalogQuery} and request.account.len==0)
  if result.account.len!=0:
    discard accountId(result.account)
    if not discoverAccount and result.account!=request.account:reject()
  if request.action==popupCatalogQuery:
    requireArray(n["occurrences"],0,MaxRows)
    result.popupCompleteness=parseCompleteness(requireText(n["completeness"],1,32))
    if n["collections"].len!=0 or n["items"].len!=0:reject()
    if result.outcome!=davSuccess:
      if n["occurrences"].len!=0 or result.omitted!=0:reject()
      return
    discard accountId(result.account)
    if result.omitted>0 and result.popupCompleteness==completeRange:reject()
    var identities=initHashSet[string]()
    for value in n["occurrences"].items:
      let occurrence=occurrenceFrom(value)
      if occurrence.identity.len!=64 or occurrence.identity in identities:reject()
      for ch in occurrence.identity:
        if ch notin {'0'..'9','a'..'f'}:reject()
      if occurrence.cancelled:reject()
      identities.incl(occurrence.identity)
      result.occurrences.add(occurrence)
    return
  if result.outcome!=davSuccess:
    if n["collections"].len!=0 or n["items"].len!=0 or result.omitted!=0:reject()
    return
  if request.action==mutationQuery:reject()
  discard accountId(result.account)
  if not discoverAccount and result.account!=request.account:reject()
  if request.action notin {collectionQuery,catalogQuery} and n["collections"].len!=0:reject()
  if request.action notin {itemsQuery,itemQuery,rangeQuery,catalogQuery} and (n["items"].len!=0 or result.omitted!=0):reject()
  if request.action==itemQuery and (n["items"].len!=1 or result.omitted!=0):reject()
  if n["items"].len+result.omitted>500:reject()
  var seen=initHashSet[string]()
  var readableCollections=initHashSet[string]()
  for c in n["collections"].items:
    exactKeys(c,["url","name","readable","creatable"])
    let url=requireText(c["url"],1,4096)
    discard canonicalCollection(url)
    if url in seen:reject()
    seen.incl(url)
    let readable=requireBool(c["readable"])
    if readable:readableCollections.incl(url)
    result.collections.add(CollectionProjection(url:url,name:requireText(c["name"],1,1024),
      readable:readable,creatable:requireBool(c["creatable"])))
  for item in n["items"].items:
    var keys= @["account","collection","resource","uid","kind","etag","title","description","location",
      "status","start","finish","due","start_tzid","finish_tzid","due_tzid","recurring","read_only"]
    var recurrence=""
    if item.kind==JObject and item.hasKey("schedule_recurrence"):
      keys.add("schedule_recurrence")
      recurrence=requireText(item["schedule_recurrence"],1,7)
      discard parseRemoteRecurrence(recurrence)
    exactKeys(item,keys)
    let id=RemoteIdentity(account:accountId(requireText(item["account"],32,32)),
      collection:collectionId(requireText(item["collection"],1,4096)),
      resource:resourceId(requireText(item["resource"],1,4096)),uid:calendarUid(requireText(item["uid"],1,4096)),
      kind:CalendarKind(requireInt(item["kind"],0,ord(high(CalendarKind)))))
    let resource=string(id.resource)
    let collection=string(id.collection)
    if request.action==catalogQuery:
      if collection notin readableCollections:reject()
    elif collection!=request.collection:reject()
    if string(id.account)!=result.account or id.kind!=request.kind or
        urlText(resourceIn(canonicalCollection(collection),resource))!=resource or resource in seen:reject()
    if request.action==itemQuery and (resource!=request.resource or string(id.uid)!=request.uid):reject()
    seen.incl(resource)
    let readOnly=requireBool(item["read_only"])
    let etag=requireText(item["etag"],0,258)
    if not readOnly and not strongEtag(etag):reject()
    result.items.add(ItemProjection(identity:id,etag:etag,title:requireText(item["title"],0,4096),
      description:mandatoryText(item["description"],16384,true),
      location:mandatoryText(item["location"],4096,true),status:requireText(item["status"],0,128),
      start:requireText(item["start"],0,128),finish:requireText(item["finish"],0,128),
      due:requireText(item["due"],0,128),startTzid:requireText(item["start_tzid"],0,128),
      finishTzid:requireText(item["finish_tzid"],0,128),dueTzid:requireText(item["due_tzid"],0,128),
      recurring:requireBool(item["recurring"]),readOnly:readOnly,scheduleRecurrence:recurrence))
    if recurrence.len!=0:
      let projected=result.items[^1]
      if readOnly or projected.recurring!=(recurrence!="once") or
          projected.startTzid.len!=0 or projected.finishTzid.len!=0 or projected.dueTzid.len!=0:reject()
      RemoteForm(summary:projected.title,description:projected.description,location:projected.location,
        start:projected.start,finish:projected.finish,due:projected.due,
        recurrence:parseRemoteRecurrence(recurrence)).validate(id.kind)
