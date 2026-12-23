## Pure endpoint and request contract; no resolver, credentials or network.
import std/strutils
import ../../scripts/native/calendar/[dav_origin, dav_protocol]

template rejects(code: untyped) =
  block:
    var matched = false
    try: code
    except DavUrlError, DavContractError: matched = true
    doAssert matched

let origin = parseOrigin("https://DAV.Fixture.Invalid:443/")
doAssert originText(origin) == "https://dav.fixture.invalid"
let principal = canonicalUrl(origin, "/principal/me/")
let home1 = resolveHref(origin, principal, "home1/")
let home2 = resolveHref(origin, principal, "home2/")
doAssert urlText(home1) == "https://dav.fixture.invalid/principal/me/home1/"
doAssert urlText(home2) == "https://dav.fixture.invalid/principal/me/home2/"
let collection = collectionUrl(origin, "https://dav.fixture.invalid/cal/")
doAssert urlText(resourceIn(collection,"a%2eics")) == "https://dav.fixture.invalid/cal/a.ics"
doAssert urlText(resourceIn(collection,"%c3%a5.ics")) == "https://dav.fixture.invalid/cal/%C3%A5.ics"
for bad in ["https://other.invalid/cal/a.ics","https://dav.fixture.invalid.evil.invalid/cal/a.ics",
            "https://dav.fixture.invalid@other.invalid/cal/a.ics",
            "https://dav.fixture.invalid:444/cal/a.ics","//dav.fixture.invalid/cal/a.ics",
            "/cal/a%2fb.ics","/cal/a%5cb.ics","/cal/%252e","/cal/%2e%2e/a.ics",
            "/cal/../a.ics","/cal//a.ics","/cal/a.ics?x","/cal/a.ics#x",
            "/cal/%00","/cal/%ff","/cal/%2","/cal/sub/a.ics","/other/a.ics"]:
  rejects:
    discard resourceIn(collection,bad)
for bad in ["https://127.1","https://0177.0.0.1","https://0x7f000001",
            "https://fixture.invalid.","http://fixture.invalid","https://fixture.invalid/a",
            "https://user@fixture.invalid","https://fixture.invalid:444"]:
  rejects:
    discard parseOrigin(bad)
doAssert originText(parseOrigin("https://127.0.0.1")) == "https://127.0.0.1"
doAssert strongEtag("\"v1\"")
for bad in ["W/\"v1\"","*","\"\"","\"a\nb\"","\"a\"b\""]:
  doAssert not strongEtag(bad)
let get = getResource(collection,"a.ics")
let put = replaceItem(collection,"a.ics","fixture","\"v1\"")
let create = createItem(collection,"new.ics","fixture")
let delete = removeItem(collection,"a.ics","\"v1\"")
doAssert requestEtag(create) == "*"
doAssert requestEtag(put) == "\"v1\""
doAssert requestEtag(delete) == "\"v1\""
doAssert classify(put,412,true) == davConflict
doAssert classify(put,200,false) == davUnknown
doAssert classify(put,503,true) == davUnknown
doAssert classify(get,503,true) == davUnavailable
doAssert classify(put,302,true) == davUnknown
doAssert classify(get,302,true) == davRejected
let discover = properties(principal,"<fixture/>",0)
doAssert classify(discover,302,true) == davRedirect
doAssert urlText(requestUrl(redirectProperties(discover,"home1/",0))) == urlText(home1)
rejects:
  discard redirectProperties(discover,"https://other.invalid/",0)
rejects:
  discard redirectProperties(discover,"home1/",3)
rejects:
  discard redirectProperties(put,"home1/",0)
rejects:
  discard replaceItem(collection,"a.ics","fixture","*")
rejects:
  discard properties(principal,"<fixture/>",2)
rejects:
  discard createItem(collection,"a.ics",repeat("x",MaxDavRequest+1))
