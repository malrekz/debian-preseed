## Pure transport fixture; no installed desktop, account or data access.
import std/[unittest, strutils]
import mailbox

suite "Help bounded lane protocol":
  test "newer generations replace pending and completed messages":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    check lane.submit(Message(kind: workQuery, generation: 1, bytes: "one"))
    check lane.submit(Message(kind: workQuery, generation: 3, bytes: "three"))
    check not lane.submit(Message(kind: workQuery, generation: 2, bytes: "two"))
    check lane.take(msg, false)
    check msg.generation == 3
    check msg.bytes == "three"
    check not lane.take(msg, false)
    check lane.publish(Message(kind: workArticle, generation: 1, bytes: "old"))
    check lane.publish(Message(kind: workArticle, generation: 2, bytes: "new"))
    lane.ack()
    check lane.receive(msg)
    check msg.generation == 2
    check msg.bytes == "new"
    check not lane.receive(msg)
  test "oversized work is refused and stop cancels pending":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    check not lane.submit(Message(kind: workQuery, generation: 1,
      bytes: repeat('x', 2 * 1024 * 1024 + 1)))
    check lane.submit(Message(kind: workQuery, generation: 2, bytes: "cancel"))
    lane.stop()
    check lane.stopping
    check not lane.take(msg, false)
    check not lane.submit(Message(kind: workQuery, generation: 3, bytes: "late"))
    lane.markDone()
    check lane.done

  test "busy earlier work class cannot starve another class":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    check lane.submit(Message(kind: workArticle, generation: 1))
    check lane.submit(Message(kind: workFind, generation: 1))
    check lane.take(msg, false)
    check msg.kind == workArticle
    check lane.submit(Message(kind: workArticle, generation: 2))
    check lane.take(msg, false)
    check msg.kind == workFind
    check lane.take(msg, false)
    check msg.kind == workArticle

  test "invalidation survives dequeue and discarded completion does not terminate worker":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    check lane.submit(Message(kind: workQuery, generation: 1, bytes: "old"))
    check lane.take(msg, false)
    check lane.current(msg)
    lane.supersede(workQuery, 2)
    check not lane.current(msg)
    check lane.publish(msg)
    check not lane.receive(msg)
    check not lane.submit(Message(kind: workQuery, generation: 1))
    check lane.submit(Message(kind: workQuery, generation: 2, bytes: "latest"))
    check lane.take(msg, false)
    check lane.current(msg)
    check lane.publish(msg)
    lane.supersede(workQuery, 3)
    check not lane.receive(msg)
    check lane.submit(Message(kind: workArticle, generation: 1))
    check lane.take(msg, false)
    check msg.kind == workArticle
    check lane.current(msg)
    lane.stop()
    check not lane.current(msg)

  test "content cancellation never discards a state-write acknowledgement":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    check lane.submit(Message(kind: workStateWrite, generation: 1))
    check lane.take(msg, false)
    lane.supersede(workStateWrite, 2)
    check lane.current(msg)
    check lane.publish(msg)
    check lane.receive(msg)
    check msg.generation == 1

  test "terminal producer state does not strand a final reply":
    let lane = newLane()
    require lane != nil
    defer: freeLane(lane)
    var msg: Message
    lane.ack()
    check not lane.receive(msg)
    # Producer publishes after that empty receive, then exits.
    check lane.publish(Message(kind: workStateRead, generation: 1, bytes: "last"))
    lane.markDone()
    check lane.done
    check not lane.drained
    lane.ack()
    check lane.receive(msg)
    check msg.bytes == "last"
    check lane.drained
    check not lane.receive(msg)
