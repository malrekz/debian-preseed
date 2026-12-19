## One-shot notification child: readiness precedes the coordinator's durable
## claim. The child checks the same provider again immediately before Notify.
import ./[private_worker, notification_wire]

proc serveNotification*[T](provider:var T; channel:var InheritedChannel;
                            deadline:int64; cancel:cint = -1) =
  mixin readiness,notify
  try:
    channel.send(encodeReadiness(provider.readiness(deadline)),deadline,cancel,NotificationWireLimit)
    let command = decodeNotification(channel.receive(deadline,cancel,NotificationWireLimit))
    let outcome = provider.notify(command,deadline)
    channel.send(encodeNotificationReceipt(receiptFor(command,outcome)),
                 deadline,cancel,NotificationWireLimit)
  finally:
    channel.close()
