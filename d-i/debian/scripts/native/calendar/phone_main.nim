## Isolated one-shot phone delivery. No wallet, CalDAV, GTK or journal.
import std/os
import ../core/deadlines
import ../session/account
import ./[private_worker,phone_wire,phone_policy]

proc phoneMain*(args:seq[string]):int =
  if args != @["--private-worker","phone-notification"]:return 64
  try:
    var channel=adoptWorkerChannel()
    let desktop=discoverDesktopAccount()
    desktop.assertSessionOpen()
    let deadline=deadlineAfter(20000)
    let attempt=decodeAttempt(channel.receive(deadline,limit=PhoneWireLimit))
    var raw:string
    var dest:PhoneDestination
    try:
      raw=readPolicy(desktop.gid)
      dest=decodePolicy(raw).destination(attempt.provider)
    except CatchableError:
      channel.send(encodeReady(attempt,false),deadline,limit=PhoneWireLimit)
      return 0
    channel.send(encodeReady(attempt,true),deadline,limit=PhoneWireLimit)
    verifyPermit(channel.receive(deadline,limit=PhoneWireLimit),attempt)
    # Revalidate the exact root-owned policy and session before POST. No
    # alternate destination, fallback provider, or retry inside this child.
    var ready=false
    try:
      desktop.assertSessionOpen()
      ready=readPolicy(desktop.gid)==raw
    except CatchableError:discard
    let receipt=if ready:postPhone(attempt,dest,deadline) else:receiptFor(attempt,phoneNotSent)
    channel.send(encodeReceipt(receipt),deadline,limit=PhoneWireLimit)
    0
  except CatchableError:1

when isMainModule:quit(phoneMain(commandLineParams()))
