## Actual one-shot network role. Request decoding precedes wallet access;
## only the enrolled account can be used. The coordinator is the sole durable
## mutation owner; this child has neither journal access nor arbitrary HTTP.
import std/[os,options,times,unicode]
import ../core/deadlines
import ../session/account
import ./[private_worker,credentials,identity,dav_origin,dav_protocol,dav_transport,
  dav_client,icalendar,network_wire,remote_form,dav_mutations,mutation_worker,mutation_contract,
  popup_model,popup_projection,popup_read_projection,local_time]

proc display(value:string; limit:int; multiline=false):string =
  # Untrusted server metadata: do not byte-truncate into invalid UTF-8.
  if validateUtf8(value) != -1:raise newException(ValueError,"invalid remote presentation")
  for rune in value.runes:
    let part=toUTF8(rune)
    if result.len+part.len>limit:break
    if int(rune)<32 or int(rune)==127:
      if multiline and int(rune) in [9,10]:result.add(part)
      else:result.add(' ')
    else:result.add(part)

proc projection(item:FreshItem; allowUpdate:bool):ItemProjection =
  let p=item.projection
  result=ItemProjection(identity:item.identity,etag:(if strongEtag(item.etag):item.etag else:""),
    title:display(p.summary.get(""),4096),description:display(p.description.get(""),16384,true),
    location:display(p.location.get(""),4096,true),status:display(p.status.get(""),128),
    start:display(p.start.get(""),128),finish:display(p.finish.get(""),128),due:display(p.due.get(""),128),
    startTzid:display(p.startTzid.get(""),128),finishTzid:display(p.finishTzid.get(""),128),
    dueTzid:display(p.dueTzid.get(""),128),recurring:p.recurring,
    readOnly:item.readOnly or not allowUpdate)
  # Preserve legacy pending-task semantics. Some servers publish a
  # completion percentage without a matching STATUS. Explicit cancellation
  # wins; the stored iCalendar status and percentage are never rewritten.
  if item.identity.kind==taskKind and p.percentComplete.get(-1)==100 and
      result.status!="CANCELLED":
    result.status="COMPLETED"
  # A lossy projection may be displayed but must not overwrite remote text.
  if result.title.len notin 1..1024 or result.title!=p.summary.get("") or result.description!=p.description.get("") or
      result.location!=p.location.get(""):result.readOnly=true
  if not result.readOnly:
    let form=p.editableForm(item.identity.kind)
    if form.isSome:result.scheduleRecurrence=remoteRecurrenceText(form.get().recurrence)

proc readPopupCatalog[T](client:var T; budget:var DavBudget; origin:DavOrigin;
                        request:NetworkRequest):NetworkReply =
  let account=accountId(request.account)
  let first=parseCivilDate(request.rangeStart)
  let last=parseCivilDate(request.rangeEnd)
  var zone=openZone(request.displayZone)
  var utc=openZone("UTC")
  result=NetworkReply(id:request.id,action:request.action,account:request.account,
    outcome:davSuccess,popupCompleteness:completeRange)
  let caps=discoverCalendarKinds(client,budget,origin,account,request.accountGeneration,{eventKind,taskKind})
  var readable=false
  var observed=0
  for cap in caps:
    if not cap.readAllowed:
      result.popupCompleteness=partialRange
      continue
    readable=true
    for kind in [eventKind,taskKind]:
      if kind notin cap.kinds:continue
      if observed>=MaxRows:
        result.popupCompleteness=truncatedRange
        break
      # Server time-ranges use UTC. A one-day margin on both sides covers
      # admitted named-zone offsets; the projection filters exact civil dates.
      # Tasks need their full bounded collection to retain undated tasks.
      let listing=if kind==eventKind:
        listCollectionRange(client,budget,account,request.accountGeneration,cap.url,kind,
          first.addDays(-1).text,last.addDays(1).text)
        else:listCollection(client,budget,account,request.accountGeneration,cap.url,kind)
      for entry in listing.observations:
        if observed>=MaxRows:
          result.popupCompleteness=truncatedRange
          break
        inc observed
        if entry.item.isNone:
          inc result.omitted
          if result.popupCompleteness==completeRange:result.popupCompleteness=partialRange
          continue
        try:
          let projected=popupOccurrence(entry.item.get(),cap.name,zone,utc)
          if projected.isNone:continue
          let row=projected.get()
          if row.undated or (row.kind==taskOccurrence and first<=row.dueDate and row.dueDate<last) or
              (row.kind==eventOccurrence and row.startDate<last and first<row.endDateExclusive):
            result.occurrences.add(row)
        except CatchableError:
          inc result.omitted
          if result.popupCompleteness==completeRange:result.popupCompleteness=partialRange
  if not readable:
    result.outcome=davReadOnly
    result.occurrences.setLen(0)
    result.omitted=0

proc readNetwork*[T](client:var T; budget:var DavBudget; origin:DavOrigin;
                     request:NetworkRequest):NetworkReply =
  request.validate()
  if request.action==popupCatalogQuery:return readPopupCatalog(client,budget,origin,request)
  if request.action notin {collectionQuery,itemsQuery,itemQuery,catalogQuery,rangeQuery}:
    raise newException(ValueError,"invalid network read")
  let account=accountId(request.account)
  result=NetworkReply(id:request.id,action:request.action,account:request.account,outcome:davSuccess)
  let caps=discoverCalendars(client,budget,origin,account,request.accountGeneration,request.kind)
  if request.action in {collectionQuery,catalogQuery}:
    # One verified discovery and one aggregate budget for the complete
    # catalog. A failed collection must not look like an empty calendar.
    for c in caps:
      let label=display(c.name,1024)
      result.collections.add(CollectionProjection(url:urlText(c.url),
        name:(if label.len==0:"Calendar" else:label),
        readable:c.readAllowed,creatable:c.createAllowed))
      if request.action==catalogQuery and c.readAllowed:
        let listing=listCollection(client,budget,account,request.accountGeneration,c.url,request.kind)
        if listing.observations.len>MaxItems-result.items.len-result.omitted:
          raise newException(ValueError,"calendar aggregate row limit exceeded")
        for entry in listing.observations:
          if entry.item.isSome:result.items.add(projection(entry.item.get(),c.updateAllowed))
          else:inc result.omitted
    if request.action==catalogQuery:
      var readable=false
      for c in result.collections:
        if c.readable:readable=true
      if not readable:
        result.outcome=davReadOnly
        result.collections.setLen(0)
    return
  var chosen:Option[CollectionCapability]
  for c in caps:
    if urlText(c.url)==request.collection:chosen=some(c)
  if chosen.isNone or not chosen.get().readAllowed:
    result.outcome=davReadOnly
    return
  let c=chosen.get()
  if request.action==itemQuery:
    let fresh=freshResource(client,budget,account,request.accountGeneration,c.url,request.resource,
      request.kind,some(calendarUid(request.uid)))
    result.items.add(projection(fresh,c.updateAllowed))
  else:
    var listing: CollectionListing
    if request.action==rangeQuery:
      listing=listCollectionRange(client,budget,account,request.accountGeneration,c.url,request.kind,
        request.rangeStart,request.rangeEnd)
    else:
      listing=listCollection(client,budget,account,request.accountGeneration,c.url,request.kind)
    for entry in listing.observations:
      if entry.item.isSome:result.items.add(projection(entry.item.get(),c.updateAllowed))
      else:inc result.omitted

proc networkMain*(args:seq[string]):int =
  if args != @["--private-worker","network"]:return 64
  try:
    var channel=adoptWorkerChannel()
    let desktop=discoverDesktopAccount()
    desktop.assertSessionOpen()
    let deadline=deadlineAfter(60000)
    let request=decodeNetworkRequest(channel.receive(deadline,limit=NetworkRequestLimit))
    var reply=NetworkReply(id:request.id,action:request.action,account:request.account,outcome:davUnavailable)
    try:
      let snapshot=readAccount(desktop)
      if request.action==accountQuery:
        reply.account=string(snapshot.id)
        reply.outcome=davSuccess
      elif string(snapshot.id)!=request.account and
          not (request.action in {catalogQuery,popupCatalogQuery} and request.account.len==0):
        reply.outcome=davConflict
      else:
        var bound=request
        if bound.action in {catalogQuery,popupCatalogQuery} and bound.account.len==0:
          bound.account=string(snapshot.id)
        var client=openVerifiedDav(desktop,snapshot,request.accountGeneration)
        var budget=newDavBudget()
        if request.action==mutationQuery:
          let stamp=getTime().utc.format("yyyyMMdd'T'HHmmss'Z'")
          let identity=request.targetIdentity()
          let creation=if request.mutation==createCalendarItem:creationIcs(request.form.get(),request.kind,identity.uid,stamp) else:""
          let patch=MetadataPatch(summary:request.summary,description:request.description,location:request.location,
            form:(if request.mutation==editCalendarMetadata:request.form else:none(RemoteForm)))
          var candidate=preflight(client,budget,snapshot.origin,request.id,identity,
            request.accountGeneration,request.mutation,request.etag,patch,stamp,creation,request.confirmSeries)
          # Once ready has been emitted, only the matching fence/receipt
          # exchange owns the result. Never send a second preflight response.
          try:
            servePrepared(candidate,channel,client,budget,deadline)
            return 0
          except CatchableError:return 1
        else:reply=readNetwork(client,budget,snapshot.origin,bound)
    except DavClientError as error:reply.outcome=error.outcome
    except MutationPreparationError as error:reply.outcome=error.outcome
    except CatchableError:reply.outcome=davUnavailable
    if reply.outcome!=davSuccess:
      reply.collections.setLen(0)
      reply.items.setLen(0)
      reply.occurrences.setLen(0)
      reply.omitted=0
    let encoded=encodeNetworkReply(reply)
    discard decodeNetworkReply(encoded,request)
    channel.send(encoded,deadline,limit=NetworkReplyLimit)
    0
  except CatchableError:1

when isMainModule:quit(networkMain(commandLineParams()))
