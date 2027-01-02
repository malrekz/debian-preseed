## Network-role-only verified account and wallet acquisition. No GUI,
## coordinator, journal, phone policy, enrollment or external prompt.
import std/[json,options,strutils,unicode]
import "../labwc-appearance/bounded_json"
import "../labwc-appearance/sha256_identity"
import "../labwc-appearance/safe_fs"
import ../session/account
import ./[identity,dav_origin,dav_protocol,dav_transport]
import ./borrowed_text

{.compile:"managed_wallet.c".}
{.push importc,cdecl,header:"\"managed_wallet.h\"".}
proc lc_wallet_open(runtime:cstring; uid:uint32; server,username:cstring):pointer
proc lc_wallet_verify(handle:pointer):cint
proc lc_wallet_password(handle:pointer):BorrowedText
proc lc_wallet_forget(handle:pointer)
proc lc_wallet_close(handle:pointer)
proc lc_wallet_fixture():cint
{.pop.}

type
  AccountSnapshot* = object
    id*:AccountId
    origin*:DavOrigin
    server*,username*:string
    digest:string
  VerifiedDavSession* = object
    transport:DavSession
    wallet:pointer
    account:DesktopAccount
    snapshot:AccountSnapshot

const AccountLimits=JsonLimits(bytes:16384,depth:3,nodes:16,members:4,stringBytes:4096)

proc unavailable() {.noreturn.} =
  raise newException(DavContractError,"managed calendar credentials unavailable")

proc decodeAccount*(raw:string):AccountSnapshot =
  let node=strictJson(raw,AccountLimits)
  exactKeys(node,["version","server","username"])
  discard requireInt(node["version"],1,1)
  result.server=requireText(node["server"],9,4096)
  result.username=requireText(node["username"],1,4096)
  if result.server.endsWith("/") or result.username!=strutils.strip(result.username) or
      ':' in result.username or validateUtf8(result.username) != -1:unavailable()
  for ch in result.username:
    if ord(ch)<32 or ord(ch)==127:unavailable()
  result.origin=parseOrigin(result.server)
  # Exact enrolled identity, independently of JSON whitespace. Preserve the
  # original server spelling separately for the existing Calix token.
  var framed="calendar-account:1:"
  for value in [result.server,result.username]:framed.add($value.len & ":" & value)
  result.id=accountId(sha256Hex(framed)[0..<32])
  result.digest=sha256Hex(raw)

proc readAccount*(desktop:DesktopAccount):AccountSnapshot =
  desktop.assertSessionOpen()
  # Each of the three named roots must remain private, matching enrollment
  # policy. Descriptor-scoped reads reject symlinks, links and unsafe modes.
  discard openTree(desktop.home,desktop.uid,privateRoot=true)
  discard openTree(desktop.home & "/.config",desktop.uid,privateRoot=true)
  var calix=openTree(desktop.home & "/.config/calix",desktop.uid,privateRoot=true)
  let raw=calix.read("fruux-account.json",16384,exactMode=0o600,nonExecutable=true)
  if raw.isNone:unavailable()
  result=decodeAccount(raw.get())

proc close*(session:var VerifiedDavSession) =
  session.transport.close()
  if session.wallet!=nil:lc_wallet_close(session.wallet)
  session.wallet=nil

proc `=destroy`*(session: VerifiedDavSession) {.raises: [].} =
  `=destroy`(session.transport)
  if session.wallet != nil: lc_wallet_close(session.wallet)
  `=destroy`((unsafeAddr session.account)[])
  `=destroy`((unsafeAddr session.snapshot)[])
proc `=copy`*(destination: var VerifiedDavSession; source: VerifiedDavSession)
  {.error: "verified calendar credentials are move-only".}

proc verifyCurrent(session:var VerifiedDavSession) =
  if session.wallet==nil:unavailable()
  session.account.assertSessionOpen()
  let fresh=readAccount(session.account)
  if fresh.digest!=session.snapshot.digest or string(fresh.id)!=string(session.snapshot.id) or
      lc_wallet_verify(session.wallet)==0:
    session.close()
    unavailable()

proc openVerifiedDav*(desktop:DesktopAccount; snapshot:AccountSnapshot;
                      authGeneration:Generation):VerifiedDavSession =
  ## The fixed network worker independently obtains this snapshot; the
  ## coordinator supplies the admitted durable account generation. No
  ## client-controlled server/username/password is used for acquisition.
  discard generation(int64(authGeneration))
  discard desktop.runtimeSocket("bus")
  result.account=desktop
  result.snapshot=snapshot
  let fresh=readAccount(desktop)
  if fresh.digest!=snapshot.digest or string(fresh.id)!=string(snapshot.id):unavailable()
  result.wallet=lc_wallet_open(desktop.runtime.cstring,desktop.uid,
    fresh.server.cstring,fresh.username.cstring)
  if result.wallet==nil:unavailable()
  try:
    result.verifyCurrent()
    let secret=lc_wallet_password(result.wallet)
    if secret.absent:unavailable()
    result.transport=openDavSessionBorrowed(fresh.origin,fresh.id,authGeneration,fresh.username,secret)
    lc_wallet_forget(result.wallet)
  except CatchableError:
    result.close()
    raise

proc perform*(session:var VerifiedDavSession; request:DavRequest; budget:var DavBudget;
              account:AccountId; expectedGeneration:Generation):DavResponse =
  session.account.assertSessionOpen()
  # Revalidate the exact account/wallet immediately before a conditional
  # write, even if discovery and GET succeeded with this short-lived session.
  if request.isMutation:session.verifyCurrent()
  result=session.transport.perform(request,budget,account,expectedGeneration)
  if result.outcome==davAuthentication:session.close()

proc walletSelfTest*():bool = lc_wallet_fixture()!=0
