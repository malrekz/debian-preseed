## Compile/link the real GIO adapter without opening any real bus.
import ../../scripts/native/calendar/[desktop_notify,notification_wire,identity]
import std/strutils

var notifier:DesktopNotifier
doAssert notifier.readiness(1)==providerUnavailable
let command = NotificationCommand(token:repeat("a",64),revision:revision(1),
  title:"Fixture",urgency:"normal")
doAssert notifier.notify(command,1)==notificationNotSent
notifier.close()
let roundTrip = decodeNotification(encodeNotification(command))
doAssert roundTrip.token==command.token
doAssert matches(decodeNotificationReceipt(encodeNotificationReceipt(
  receiptFor(command,notificationUnknown))),command)
var refused = false
try:
  discard decodeNotification(encodeNotification(command).replace("\"type\":\"notify\"",
    "\"type\":\"notify\",\"type\":\"notify\""))
except CatchableError:refused = true
doAssert refused
