## Worker-only half of the private one-shot mutation exchange. It has no
## state filesystem or journal capability. The inherited channel owns the
## creator/parent lifecycle; the prepared request can be consumed only once.
import ./[private_worker, mutation_wire, dav_mutations, dav_transport]

proc servePrepared*[T](candidate:var PreparedMutation; channel:var InheritedChannel;
                       client:var T; budget:var DavBudget; deadline:int64;
                       cancel:cint = -1) =
  try:
    channel.send(encodeReady(candidate.describe()),deadline,cancel,MutationWireLimit)
    let permit = decodePermit(channel.receive(deadline,cancel,MutationWireLimit))
    let receipt = candidate.dispatch(permit,client,budget)
    channel.send(encodeReceipt(receipt),deadline,cancel,MutationWireLimit)
  finally:
    candidate.abandon()
    channel.close()
