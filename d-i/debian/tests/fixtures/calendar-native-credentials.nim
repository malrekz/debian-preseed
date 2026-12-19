## Pure account snapshot and linked libsecret ABI fixture. No wallet access,
## secret values, session connection, HTTP or installed-system operations.
import std/strutils
import ../../scripts/native/calendar/[identity,dav_origin,credentials]

template refused(body:untyped) =
  block:
    var rejected=false
    try:body
    except CatchableError:rejected=true
    doAssert rejected

let first=decodeAccount("""{"version":1,"server":"https://DAV.example:443","username":"User@Example.com"}""")
let second=decodeAccount("""{ "version":1, "server":"https://DAV.example:443", "username":"User@Example.com" }""")
doAssert string(first.id)==string(second.id)
doAssert originText(first.origin)=="https://dav.example"
doAssert first.server=="https://DAV.example:443"
doAssert string(first.id)!=string(decodeAccount("""{"version":1,"server":"https://dav.example","username":"Other@example.com"}""").id)
for raw in [
    """{"version":1,"server":"http://dav.example","username":"User"}""",
    """{"version":1,"server":"https://dav.example/path","username":"User"}""",
    """{"version":1,"server":"https://dav.example","username":"bad:login"}""",
    """{"version":1,"server":"https://dav.example","username":" User"}""",
    """{"version":1,"server":"https://dav.example","username":"User","password":"unexpected"}""",
    """{"version":1,"server":"https://dav.example","username":"User","username":"Other"}"""]:
  refused:discard decodeAccount(raw)
doAssert walletSelfTest()
