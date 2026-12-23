## Isolated private transport and journal integration. The worker uses
## a scripted provider; no actual session bus, sound or desktop access.
import std/[os,options,strutils]
import posix
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[identity,effects,journal,journal_store,local_time,
  local_runtime,private_worker,notification_wire,notification_worker,notification_exchange]
type Provider = object
  mode:string
  called:bool
proc readiness(p:var Provider; deadline:int64):ProviderReadiness =
  if p.mode=="blocked":dndActive else:providerReady
proc notify(p:var Provider; command:NotificationCommand; deadline:int64):NotificationResult =
  doAssert not p.called
  p.called = true
  doAssert command.title=="Fixture" and command.body=="Body\nText"
  case p.mode
  of "accepted":notificationAccepted
  of "no-send":notificationNotSent
  else:notificationUnknown

if paramCount()==2 and paramStr(1)=="--private-worker" and paramStr(2)=="local-notification":
  var channel = adoptWorkerChannel()
  let deadline = deadlineAfter(5000)
  let mode = channel.receive(deadline,limit=32)
  doAssert mode in ["accepted","no-send","blocked","lost","wrong"]
  var provider = Provider(mode:mode)
  if mode in ["accepted","no-send"]:
    serveNotification(provider,channel,deadline)
    doAssert provider.called
  else:
    channel.send(encodeReadiness(provider.readiness(deadline)),deadline)
    if mode!="blocked":
      let command = decodeNotification(channel.receive(deadline))
      discard provider.notify(command,deadline)
      if mode=="wrong":
        var reply = receiptFor(command,notificationAccepted)
        reply.token = repeat("0",64)
        channel.send(encodeNotificationReceipt(reply),deadline)
    channel.close()
  quit(0)

if paramCount()!=2 or getuid()==0 or getuid()!=geteuid():quit(1)
let binary = paramStr(1)
let root = paramStr(2)
if not binary.isAbsolute or not root.isAbsolute or root.lastPathPart!="fixture-notification":quit(1)
let uid = uint32(getuid())
let id = operationId(repeat("a",32))
let source = repeat("b",64)
var zone = openZone("UTC")
let anchor = resolve(zone,parseCivil("2026-12-06T09:00:00"))
let draft = LocalDraft(title:"Fixture",body:"Body\nText",timezone:"UTC",urgency:"normal",
  anchor:anchor,sound:true)
initializeFreshJournal(root,uid,id,source)
var owner = openJournal(root,uid,id,source)
var index:LocalIndex
for i,mode in ["accepted","no-send","blocked","lost","wrong"]:
  let local = localReminderId(repeat($(i+1),32))
  owner.putLocal(local,draft,revision(0),owner.ownerRevision())
  index.refresh(owner,local)
  let due = index.takeReady(anchor.epoch)[0]
  doAssert string(due.id)==string(local)
  var child = spawnWorker(binary,localNotificationRole,root,root)
  let deadline = deadlineAfter(5000)
  child.send(mode,deadline,limit=32)
  let effect = exchangeNotification(index,owner,child,due,anchor.epoch,deadline)
  doAssert not effect.stopRequired
  let record = owner.localRecord(local).get()
  case mode
  of "accepted":
    doAssert effect.outcome.get()==localAccepted and effect.soundEligible
    doAssert record.lifecycle==delivered
  of "no-send":
    doAssert effect.outcome.get()==localNotSent and not effect.soundEligible
    doAssert record.lifecycle==scheduled
    doAssert owner.snapshot().receipt(localKey(record)).get().state==notSent
  of "blocked":
    doAssert effect.outcome.isNone and not effect.soundEligible
    doAssert owner.snapshot().receipt(localKey(record)).isNone
  else:
    doAssert effect.outcome.get()==localUnknown and not effect.soundEligible
    doAssert record.reviewRequired
  doAssert index.nextDeadline().isNone
owner.close()
