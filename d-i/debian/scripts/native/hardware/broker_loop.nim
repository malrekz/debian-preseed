## Persistent, single-owner broker socket reactor. Slow privileged helpers
## pump only local I/O and cached status, never reenter policy mutations.
## A lease is owned by an admitted connected socket, not a PID.
import std/[json,posix]
import selection, transaction, state_store, broker_protocol, broker_owner, local_socket

type
  Phase = enum free,receiving,queued,processing,sending,leased
  Client = object
    phase:Phase
    fd:cint
    uid:uint32
    expires:int64
    frameBytes,replyBytes:seq[byte]
    offset:int
    request:ControlRequest
    token:LeaseToken
    disconnected:bool
  Reactor* {.acyclic.} = ref object
    broker*:Broker
    listener:cint
    clients:array[maxLeases,Client]
    rate:RateLimit
    releases:seq[LeaseToken]
    pollRows:seq[PollRow]
    pollIndices:seq[int]
    releaseScratch:seq[LeaseToken]
    pumping:bool
    watchdogNotify:proc() {.closure.}
    watchdogIntervalMs,nextWatchdog:int64
    busy,closing*:bool
    outputBytes:int

const outputBudget=8*1024*1024
proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc initReactor*(broker:Broker; listener:cint):Reactor =
  if broker==nil or listener<3: fail("invalid broker reactor")
  result=Reactor(broker:broker,listener:listener,busy:true,
    pollRows:newSeqOfCap[PollRow](maxLeases+1),
    pollIndices:newSeqOfCap[int](maxLeases+1),
    releaseScratch:newSeqOfCap[LeaseToken](16))
  for client in result.clients.mitems: client.fd= -1

proc drop(reactor:Reactor; index:int) =
  let client=addr reactor.clients[index]
  if client.phase==free: return
  if client.fd>=0: discard posix.close(client.fd)
  client.fd= -1
  if client.phase==processing:
    # A nested helper pump cannot invalidate the action's token reference or
    # recycle the slot while its owning request is in progress.
    client.disconnected=true
    return
  reactor.outputBytes-=client.replyBytes.len
  if client.token.kind!=noLease:
    if reactor.releases.len>=maxLeases: fail("release queue overflow")
    reactor.releases.add(client.token)
  client[]=Client(fd: -1)

proc finish(reactor:Reactor; index:int; value:JsonNode) =
  let client=addr reactor.clients[index]
  if client.disconnected:
    client.phase=queued
    reactor.drop(index)
    return
  var data= $value & "\n"
  if data.len>maxBytes or reactor.outputBytes+data.len>outputBudget:
    if client.token.kind!=noLease:
      # No success acknowledgement, therefore no retained lease.
      client.phase=queued
      reactor.drop(index)
      return
    data="{\"ok\":false,\"error\":\"hardware reply exceeds bounded output budget\"}\n"
  if reactor.outputBytes+data.len>outputBudget:
    client.phase=queued
    reactor.drop(index)
    return
  reactor.outputBytes+=data.len
  var bytes=newSeq[byte](data.len)
  for i in 0..<data.len: bytes[i]=byte(data[i])
  client.replyBytes=ensureMove(bytes)
  client.frameBytes.setLen(0)
  client.offset=0
  client.phase=sending
  client.expires=nowMillis()+5000

proc reject(reactor:Reactor; index:int; message:string) =
  let client=addr reactor.clients[index]
  if client.token.kind!=noLease:
    if reactor.releases.len>=maxLeases: fail("release queue overflow")
    reactor.releases.add(client.token)
    client.token=LeaseToken()
  reactor.finish(index,%*{"ok":false,"error":message[0..<min(message.len,8192)]})

proc acceptClients(reactor:Reactor) =
  if reactor.closing: return
  var acceptRem = 8
  while acceptRem > 0:
    dec acceptRem
    var uid:uint32
    let fd=acceptPeer(reactor.listener,addr uid)
    if fd == -2: return
    if fd == -3: continue
    if fd<0: fail("broker accept failed")
    if uid!=0 and uid!=reactor.broker.config.uid:
      discard posix.close(fd)
      continue
    var index= -1
    var total=0
    for i,client in reactor.clients:
      if client.phase==free:
        if index<0: index=i
      else: inc total
    if index<0 or (uid!=0 and total>=64):
      discard posix.close(fd)
      continue
    reactor.clients[index]=Client(fd:fd,uid:uid,phase:receiving,expires:nowMillis()+5000)

proc receiveClient(reactor:Reactor; index:int) =
  let client=addr reactor.clients[index]
  if client.fd<0: return
  if client.phase!=receiving:
    var extra:char
    let n=receive(client.fd,addr extra,1)
    if n != -2: reactor.drop(index) # EOF or extra bytes release/close
    return
  var buffer: array[4096, byte]
  let n=receive(client.fd,addr buffer[0],csize_t(min(buffer.len,4097-client.frameBytes.len)))
  if n == -2: return
  if n<=0:
    reactor.drop(index)
    return
  let previous=client.frameBytes.len
  client.frameBytes.setLen(previous+int(n))
  copyMem(addr client.frameBytes[previous],addr buffer[0],int(n))
  if client.frameBytes.len>4096:
    reactor.reject(index,"hardware request exceeds 4096 bytes")
    return
  var newline= -1
  for i in previous..<client.frameBytes.len:
    if client.frameBytes[i]==byte('\n'):
      newline=i
      break
  if newline<0: return
  if newline!=client.frameBytes.len-1:
    reactor.reject(index,"one bounded request per socket")
    return
  var frame=newString(client.frameBytes.len)
  for i in 0..<client.frameBytes.len: frame[i]=char(client.frameBytes[i])
  try:
    client.request=parseRequest(frame,reactor.broker.runtime.selection.installed)
    reactor.rate.charge(nowMillis(),client.uid,client.request.action)
    if client.request.action==Action.status and (reactor.busy or not reactor.broker.runtime.ready):
      # Required by the custom PPD provider while PID 1 waits for the broker.
      reactor.finish(index,%*{"ok":true,"result":reactor.broker.status()})
    else:
      client.phase=queued
      client.expires=nowMillis()+(if reactor.broker.runtime.ready: 5000 else: 50000)
  except CatchableError as exc:
    reactor.reject(index,exc.msg)

proc writeClient(reactor:Reactor; index:int) =
  let client=addr reactor.clients[index]
  if client.phase!=sending or client.fd<0: return
  let n=transmit(client.fd,unsafeAddr client.replyBytes[client.offset],
    csize_t(min(65536,client.replyBytes.len-client.offset)))
  if n == -2: return
  if n<=0:
    reactor.drop(index)
    return
  client.offset+=int(n)
  if client.offset==client.replyBytes.len:
    reactor.outputBytes-=client.replyBytes.len
    client.replyBytes.setLen(0)
    client.offset=0
    if client.token.kind==noLease: reactor.drop(index)
    else:
      client.phase=leased
      client.expires=0

proc maybeNotifyWatchdog(reactor:Reactor; now:int64) =
  if reactor.watchdogIntervalMs<=0 or reactor.watchdogNotify==nil or now<reactor.nextWatchdog:
    return
  try:
    reactor.watchdogNotify()
  except CatchableError:
    discard
  reactor.nextWatchdog=now+reactor.watchdogIntervalMs

proc pump*(reactor:Reactor; timeout=0) =
  if reactor.closing or reactor.pumping: return
  reactor.pumping=true
  defer: reactor.pumping=false
  let now=nowMillis()
  reactor.maybeNotifyWatchdog(now)
  reactor.pollRows.setLen(0)
  reactor.pollIndices.setLen(0)
  reactor.pollRows.add(PollRow(fd:reactor.listener,events:readable))
  reactor.pollIndices.add(-1)
  var wait=timeout
  if reactor.watchdogIntervalMs>0:
    wait=min(wait,int(max(0'i64,reactor.nextWatchdog-now)))
  for i,client in reactor.clients:
    if client.phase==free or client.fd<0: continue
    let events=if client.phase==sending: readable or writable else: readable
    reactor.pollRows.add(PollRow(fd:client.fd,events:events))
    reactor.pollIndices.add(i)
    if client.phase in {receiving,queued,sending}:
      wait=min(wait,int(max(0'i64,client.expires-now)))
  let ready=pollSockets(reactor.pollRows,wait)
  if ready>0:
    for rowIndex,row in reactor.pollRows:
      if row.revents==0: continue
      let index=reactor.pollIndices[rowIndex]
      if index<0:
        if (row.revents and errorEvents)!=0: fail("activation listener failed")
        reactor.acceptClients()
        continue
      if reactor.clients[index].fd!=row.fd: continue
      if (row.revents and readable)!=0: reactor.receiveClient(index)
      if reactor.clients[index].fd==row.fd and (row.revents and writable)!=0:
        reactor.writeClient(index)
      if reactor.clients[index].fd==row.fd and (row.revents and errorEvents)!=0:
        reactor.drop(index)
  let after=nowMillis()
  reactor.maybeNotifyWatchdog(after)
  for i,client in reactor.clients:
    if client.phase in {receiving,queued,sending} and after>=client.expires:
      if client.phase==queued: reactor.reject(i,"hardware controller busy; request was not executed")
      else: reactor.drop(i)

proc releasePending(reactor:Reactor) =
  # Drain the bounded set without applying each intermediate lease profile.
  # A helper pump may queue new disconnects during the single reconcile.
  if reactor.releases.len==0: return
  swap(reactor.releaseScratch,reactor.releases)
  reactor.releases.setLen(0)
  defer: reactor.releaseScratch.setLen(0)
  for value in reactor.releaseScratch:
    var token=value
    reactor.broker.release(token,reconcileNow=false)
  if not reactor.broker.runtime.stopping: reactor.broker.reconcile()

proc serveOne(reactor:Reactor):bool =
  if reactor.broker.runtime.stopping or not reactor.broker.runtime.ready: return false
  for i in 0..<reactor.clients.len:
    let client=addr reactor.clients[i]
    if client.phase!=queued: continue
    if nowMillis()>=client.expires:
      reactor.reject(i,"hardware controller busy; request was not executed")
      continue
    reactor.busy=true
    client.phase=processing
    try:
      let value=reactor.broker.process(client.request,client.uid,client.token)
      reactor.finish(i,%*{"ok":true,"result":value})
    except CatchableError as exc:
      reactor.reject(i,exc.msg)
    finally: reactor.busy=false
    return true

proc run*(reactor:Reactor; persisted:JsonNode; stopping:proc():bool {.closure.};
          readyNotify:proc() {.closure.};
          watchdogNotify:proc() {.closure.} = nil; watchdogIntervalMs = 0'i64) =
  if stopping==nil or readyNotify==nil: fail("missing reactor lifecycle owner")
  try:
    reactor.broker.initialize(persisted)
    if stopping(): return
    readyNotify() # Must precede autostart activation ordered after Type=notify.
    if watchdogNotify!=nil and watchdogIntervalMs>0:
      reactor.watchdogNotify=watchdogNotify
      reactor.watchdogIntervalMs=watchdogIntervalMs
      reactor.nextWatchdog=nowMillis()+watchdogIntervalMs
    reactor.broker.ready()
    reactor.busy=false
    var tick=nowMillis()+int64(reactor.broker.config.pollSeconds)*1000
    while not stopping() and not reactor.broker.runtime.stopping:
      var now=nowMillis()
      reactor.maybeNotifyWatchdog(now)
      reactor.busy=true
      if reactor.releases.len>0:
        reactor.releasePending()
        now=nowMillis()
      if now>=tick:
        reactor.broker.reconcile(health=true)
        now=nowMillis()
        reactor.maybeNotifyWatchdog(now)
        tick=now+int64(reactor.broker.config.pollSeconds)*1000
      reactor.busy=false
      if reactor.serveOne(): continue
      var sleepMs=max(0'i64,min(60000'i64,tick-now))
      if reactor.watchdogIntervalMs>0:
        sleepMs=min(sleepMs,max(0'i64,reactor.nextWatchdog-now))
      reactor.pump(int(sleepMs))
  finally:
    reactor.watchdogNotify=nil
    reactor.watchdogIntervalMs=0
    reactor.closing=true
    reactor.busy=true
    reactor.broker.runtime.stopping=true
    if reactor.listener>=0:
      discard posix.close(reactor.listener)
      reactor.listener= -1
    for index in 0..<reactor.clients.len: reactor.drop(index)
    reactor.releasePending()
    reactor.broker.shutdown()
