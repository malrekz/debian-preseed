## Native callback/ABI checks only. No curl session, DNS, HTTP or credentials.
import ../../scripts/native/calendar/[dav_origin, dav_protocol, dav_transport]
proc callbackFixture(): cint {.importc: "lc_dav_callback_fixture", cdecl,
  header: "\"dav_http.h\"".}
doAssert callbackFixture() == 1
# A default/closed handle cannot authorize a request. No network is attempted.
import ../../scripts/native/calendar/identity
import std/strutils
var closed: DavSession
var budget: DavBudget
let origin = parseOrigin("https://fixture.invalid")
let request = getResource(collectionUrl(origin, "/cal/"), "item.ics")
var failed = false
try:
  discard closed.perform(request, budget, accountId(repeat("a",32)), generation(1))
except DavContractError:
  failed = true
doAssert failed
