## Actual private child + coordinator journal; scripted native HTTP role.
## No external DNS, HTTP, wallet, real account or service-manager access.
import std/[os, options, strutils, times]
import posix
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[identity, effects, journal, journal_store,
  dav_origin, dav_protocol, dav_transport, icalendar, dav_mutations,
  mutation_contract, mutation_wire, private_worker, mutation_exchange, mutation_worker, schedule_wake, network_wire]
type Scripted = object
  responses:seq[DavResponse]
  cursor:int

proc perform(client:var Scripted; request:DavRequest; budget:var DavBudget;
             account:AccountId; authGeneration:Generation):DavResponse =
  doAssert int64(authGeneration)==1 and string(account)==repeat("a",32)
  doAssert client.cursor<client.responses.len
  result = client.responses[client.cursor]
  if client.cursor == 4:
    doAssert requestMethod(request) == replaceResource
    doAssert requestEtag(request) == "\"v1\""
  else:
    doAssert not request.isMutation()
  inc client.cursor

let origin = parseOrigin("https://fixture.invalid")
let account = accountId(repeat("a",32))
let authGen = generation(1)
proc target(mode:string):RemoteIdentity =
  RemoteIdentity(account:account,collection:collectionId("https://fixture.invalid/cal/"),
    resource:resourceId("https://fixture.invalid/cal/" & mode & ".ics"),
    uid:calendarUid("fixture-" & mode),kind:taskKind)
proc requestId(mode:string):OperationId =
  operationId(repeat((case mode
    of "ok":"1"
    of "lost":"2"
    of "wrong":"3"
    of "corrupt":"4"
    of "sync":"5"
    of "cancel":"6"
    of "typed-reject":"7"
    else:"8"),32))

proc xml(content:string):string =
  "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    content & "</d:multistatus>"
proc row(href,props:string):string =
  "<d:response><d:href>" & href & "</d:href><d:propstat><d:prop>" & props &
    "</d:prop><d:status>HTTP/1.1 200 Fixture</d:status></d:propstat></d:response>"
proc reply(raw:string):DavResponse =
  DavResponse(outcome:davSuccess,status:207,body:raw)

proc script(mode:string):Scripted =
  let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//EN\r\nBEGIN:VTODO\r\n" &
    "UID:fixture-" & mode & "\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
  Scripted(responses: @[
    reply(xml(row("/","<d:current-user-principal><d:href>/principal/</d:href></d:current-user-principal>"))),
    reply(xml(row("/principal/","<c:calendar-home-set><d:href>/</d:href></c:calendar-home-set>"))),
    # The collection must be inside the discovered home.
    reply(xml(row("/cal/","<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>" &
      "<c:supported-calendar-component-set><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>" &
      "<d:current-user-privilege-set><d:privilege><d:read/></d:privilege>" &
      "<d:privilege><d:write-content/></d:privilege></d:current-user-privilege-set>"))),
    DavResponse(outcome:davSuccess,status:200,etag:"\"v1\"",body:ics),
    DavResponse(outcome:davSuccess,status:204,etag:"\"v2\"")])

if paramCount()==2 and paramStr(1)=="--private-worker" and paramStr(2)=="network":
  var channel = adoptWorkerChannel()
  let deadline = deadlineAfter(5000)
  let mode = channel.receive(deadline,limit=16)
  doAssert mode in ["ok","lost","wrong","corrupt","sync","cancel","typed-reject","typed-ok"]
  if mode=="typed-reject":
    channel.send(encodeNetworkReply(NetworkReply(id:requestId(mode),action:mutationQuery,
      account:string(account),outcome:davConflict)),deadline,limit=MutationWireLimit)
    quit(0)
  var client = script(mode)
  var budget: DavBudget
  let id = if mode == "wrong": operationId(repeat("9",32)) else: requestId(mode)
  var prepared = preflight(client,budget,origin,id,target(mode),authGen,
    editCalendarMetadata,"\"v1\"",MetadataPatch(summary:some("Changed")),"20261206T120000Z")
  if mode in ["ok","sync","typed-ok"]:
    servePrepared(prepared,channel,client,budget,deadline)
    doAssert client.cursor == 5
  else:
    channel.send(encodeReady(prepared.describe()),deadline,limit=MutationWireLimit)
    let permit = decodePermit(channel.receive(deadline,limit=MutationWireLimit))
    var receipt = prepared.dispatch(permit,client,budget)
    doAssert client.cursor == 5
    if mode == "corrupt":
      receipt.fingerprint = repeat("0",64)
      channel.send(encodeReceipt(receipt),deadline,limit=MutationWireLimit)
    # "lost" simulates worker termination after one provider invocation
    # but before receipt delivery; "wrong" must never get a permit.
    channel.close()
  quit(0)

if paramCount()!=2 or getuid()==0 or getuid()!=geteuid():quit(1)
let binary = paramStr(1)
let root = paramStr(2)
if not binary.isAbsolute or not root.isAbsolute or root.lastPathPart!="fixture-mutation":quit(1)
let uid = uint32(getuid())
let id = operationId(repeat("a",32))
let source = repeat("b",64)
initializeFreshJournal(root,uid,id,source)
block:
  var owner = openJournal(root,uid,id,source)
  var typedCommitted=false
  for mode in ["ok","lost","wrong","corrupt","sync","cancel","typed-reject","typed-ok","typed-ok"]:
    var child = spawnWorker(binary,networkRole,root,root)
    let deadline = deadlineAfter(5000)
    child.send(mode,deadline,limit=16)
    let expected = MutationExpectation(id:requestId(mode),identity:target(mode),
      accountGeneration:authGen,action:editCalendarMetadata,expectedEtag:"\"v1\"")
    var result:MutationExchange
    if mode=="sync":
      result=exchangeMutation(owner,child,expected,LinkPlan(kind:preserveLink),
        revision(0),owner.ownerRevision(),deadline)
    else:
      let baseline=owner.ownerRevision()
      let identity=target(mode)
      var session=if mode in ["typed-reject","typed-ok"]:
        startNetworkMutation(child,NetworkRequest(id:requestId(mode),action:mutationQuery,
          account:string(identity.account),accountGeneration:authGen,kind:identity.kind,
          collection:string(identity.collection),resource:string(identity.resource),uid:string(identity.uid),
          etag:"\"v1\"",mutation:editCalendarMetadata,summary:some("Changed")),
          LinkPlan(kind:preserveLink),revision(0),baseline,deadline)
        else:startMutation(child,expected,LinkPlan(kind:preserveLink),revision(0),baseline,deadline)
      let duplicate=mode=="typed-ok" and owner.operationRecord(requestId(mode)).isSome
      if mode=="typed-ok" and not duplicate:
        let control=owner.localPause()
        discard owner.setLocalPause(not control.globalPaused,control.revision,owner.ownerRevision())
        doAssert int64(owner.ownerRevision())>int64(baseline)
      doAssert child.responseDescriptor()<0 and session.responseDescriptor()>=0
      doAssert session.deadline().get()==deadline
      var wake=openScheduleWake()
      wake.arm(some(getTime().toUnix()+6))
      while session.active():
        let reasons=wake.wait(-1,-1,worker=session.responseDescriptor())
        if workerWake in reasons or dueWake in reasons:
          discard session.advanceMutation(owner)
          if mode=="cancel" and session.active():
            let record=owner.operationRecord(requestId(mode))
            if record.isSome and record.get().phase==dispatching:
              session.abortMutation(owner)
              session.abortMutation(owner)
      doAssert session.responseDescriptor()<0 and session.deadline().isNone
      result=session.mutationResult()
    doAssert not result.stopRequired and result.workerExit.kind != workerUncertain
    if mode in ["ok","sync"]:
      doAssert result.phase.get() == committed
      doAssert result.diagnostic == exchangeOk
    elif mode=="typed-reject":
      doAssert result.phase.isNone and result.preflightOutcome.get()==davConflict
      doAssert owner.operationRecord(requestId(mode)).isNone
    elif mode=="typed-ok":
      # The second invocation with the same operation ID cannot inherit
      # the already committed result or send another permit.
      doAssert owner.operationRecord(requestId(mode)).get().phase==committed
      if typedCommitted:
        doAssert result.phase.isNone and result.diagnostic==admissionFailed
      else:
        doAssert result.phase.get()==committed
        typedCommitted=true
    elif mode == "wrong":
      doAssert result.phase.isNone
      doAssert owner.operationRecord(requestId(mode)).isNone
    else:
      doAssert result.phase.get() == operationUnknown
      doAssert owner.operationRecord(requestId(mode)).get().phase == operationUnknown
  owner.close()
block:
  var owner = openJournal(root,uid,id,source)
  doAssert not owner.recoverJournal()
  doAssert owner.operationRecord(requestId("ok")).get().phase == committed
  doAssert owner.operationRecord(requestId("lost")).get().phase == operationUnknown
  doAssert owner.operationRecord(requestId("corrupt")).get().phase == operationUnknown
  doAssert owner.operationRecord(requestId("cancel")).get().phase == operationUnknown
  doAssert owner.operationRecord(requestId("sync")).get().phase == committed
  owner.close()
