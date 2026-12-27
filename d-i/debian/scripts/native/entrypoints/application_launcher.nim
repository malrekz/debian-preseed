## The public desktop activation owner. A desktop file is an identity only.
## Never open an arbitrary desktop file, evaluate shell syntax or infer argv.
when not defined(linux):
  {.error: "Linux managed application launcher required".}
import std/[os, strutils, posix]
import native_process, native_session_account, native_session_dispatch
import native_generic_prepare, native_named_prepare
when defined(webappEnabled):
  import native_webapp_prepare

const
  anchor = "__INSTALLER_PATH_DIR_USR__"
  launcher = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  actions = ["Default", "Launch", "IntelAccelerated", "NvidiaAccelerated",
    "PurePrivacy", "TemporaryProfile", "ANOM"]
  markers = ["LABWC_MANAGED_APP_SESSION_UNIT", "LABWC_NATIVE_APP_SESSION_UNIT",
    "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT"]

{.emit: """
#include <sys/stat.h>
#include <unistd.h>
static int launcher_trusted(const char *anchor, const char *path) {
    struct stat root, file;
    return !lstat(anchor,&root) && S_ISDIR(root.st_mode) && !(root.st_mode&0022) &&
      !lstat(path,&file) && S_ISREG(file.st_mode) && file.st_uid==root.st_uid &&
      !(file.st_mode&0022) && file.st_size>0 && !access(path,X_OK);
}
""".}
proc trustedRaw(anchor, path: cstring): cint {.importc: "launcher_trusted", nodecl.}

proc reject(reason = "invalid managed desktop launch") {.noreturn.} =
  raise newException(ValueError, reason)

func validId(id: string): bool =
  if id.len notin 9..255 or not id.endsWith(".desktop") or
      id[0] notin {'A'..'Z','a'..'z','0'..'9','_'}: return false
  for ch in id:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_','-','.'}: return false
  true

func hexDigit(ch: char): int =
  case ch
  of '0'..'9': ord(ch)-ord('0')
  of 'a'..'f': ord(ch)-ord('a')+10
  of 'A'..'F': ord(ch)-ord('A')+10
  else: -1

proc desktopId(reference: string): string =
  if reference.len notin 1..4096: reject()
  var path = reference
  if reference.startsWith("file:"):
    # Accept only local absolute file URIs. Strict percent decoding, no
    # query/fragment, authority, encoded separator or traversal semantics.
    var encoded = reference[5..^1]
    if encoded.startsWith("//localhost/"): encoded = encoded[11..^1]
    elif encoded.startsWith("///"): encoded = encoded[2..^1]
    elif not encoded.startsWith("/") or encoded.startsWith("//"): reject()
    if '?' in encoded or '#' in encoded: reject()
    path = newStringOfCap(encoded.len)
    var i = 0
    while i < encoded.len:
      if encoded[i] == '%':
        if i+2 >= encoded.len: reject()
        let hi = hexDigit(encoded[i+1])
        let lo = hexDigit(encoded[i+2])
        if hi < 0 or lo < 0: reject()
        let ch = char(hi*16+lo)
        if ch in {'/','\\'}: reject()
        path.add(ch)
        i += 3
      else:
        path.add(encoded[i])
        inc i
  for ch in path:
    if ord(ch)<32 or ord(ch)==127: reject()
  if '/' in path:
    if not path.startsWith("/"): reject()
    let components = path[1..^1].split('/')
    for component in components:
      if component in ["", ".", ".."]: reject()
    path = components[^1]
  if not validId(path): reject()
  path

type Request = object
  id, action: string
  payload: seq[string]

proc parseRequest(args: seq[string]): Request =
  if args.len == 0: reject()
  # The single positional identity is mandatory. %k expansion is the
  # caller's responsibility; an absent or unexpanded value is an error.
  result.id = desktopId(args[0])
  var i = 1
  result.action = "Default"
  if i < args.len and args[i].startsWith("--action="):
    result.action = args[i][9..^1]
    inc i
  if result.action notin actions: reject()
  if i < args.len:
    if args[i] != "--": reject()
    inc i
    result.payload = args[i..^1]

proc selfTest(): bool =
  for reference in ["code.desktop", "/usr/local/share/applications/code.desktop",
      "/home/a user/.local/share/applications/code.desktop",
      "file:///usr/local/share/applications/code.desktop",
      "file://localhost/usr/share/applications/%63ode.desktop",
      "file:///home/a%20user/.local/share/applications/code.desktop"]:
    let req = parseRequest(@[reference,"--action=Launch","--","", "--mode=temporary", "a b", "--", "$HOME", ";false"])
    if req.id != "code.desktop" or req.action != "Launch" or
        req.payload != @["", "--mode=temporary", "a b", "--", "$HOME", ";false"]: return false
  for args in [@["code.desktop"], @["code.desktop","--"]]:
    let req = parseRequest(args)
    if req.id != "code.desktop" or req.action != "Default" or req.payload.len != 0: return false
  for args in [newSeq[string](), @[""], @["%k"], @["--"], @["--action=Launch","--"],
      @["--desktop-id=code.desktop","--"], @["--desktop-id=code.desktop","%k","--"],
      @["code.desktop","other.desktop","--"], @["code.desktop","--action=Launch","--action=Launch"],
      @["file://foreign/usr/share/code.desktop"], @["file:///usr/%2fcode.desktop"],
      @["file:///usr/%5Ccode.desktop"], @["file:///usr/%00code.desktop"],
      @["file:///usr/../code.desktop"], @["file:///usr/%2e%2e/code.desktop"],
      @["file:///usr/%GG.desktop"], @["file:///usr/code.desktop?x=y"],
      @["file:///usr/code.desktop#section"], @["../code.desktop"],
      @["code.desktop","--action=Unknown"], @["code.desktop","unseparated"]]:
    try:
      discard parseRequest(args)
      return false
    except ValueError: discard
  true

proc replace(path: string; args: seq[string]) {.noreturn.} =
  if trustedRaw(anchor.cstring,path.cstring) == 0: reject()
  unblockShutdown()
  execInherited(@[path] & args)

proc main() =
  let args = commandLineParams()
  if args == @["--installer-self-test"]:
    var failed: seq[string]
    template runSelfTest(name: string; body: untyped) =
      try:
        if not (body): failed.add(name)
      except CatchableError:
        failed.add(name)
    runSelfTest("request", selfTest())
    runSelfTest("genericPrepare", genericPreparationSelfTest())
    runSelfTest("namedPrepare", namedPreparationSelfTest())
    if failed.len > 0:
      stderr.writeLine("app-launcher self-test: " & failed.join(","))
      quit(1)
    quit(0)
  if getuid() == 0 or getuid() != geteuid(): reject()
  if args.len > 4096: reject()
  var size = 0
  for arg in args:
    size += arg.len+1
    if arg.len > 131071 or size > 512*1024: reject()
  let label = launcherConfinementLabel()
  if args.len > 0 and args[0] in ["--internal-generic", "--generic-reentry"]:
    for marker in markers:
      if getEnv(marker).len != 0: reject("nested session marker forbidden")
    if matchesConfinementBase(label, "labwc-app"):
      # The only self-exec transition from the named parent enters the
      # narrower, unattached generic profile; it cannot reenter named policy.
      if args[0] != "--internal-generic": reject("invalid generic self-exec argument")
      replace(launcher,@["--generic-reentry"] & args[1..^1])
    if isUnconfinedOrAbsent(label):
      stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    elif not validGenericDispatchLabel(label):
      reject("unexpected AppArmor confinement label for generic launch")
    runGenericPreparation(args[1..^1])
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
  elif not (matchesConfinementBase(label, "labwc-app") or
            matchesConfinementBase(label, "labwc-chatgpt") or
            matchesConfinementBase(label, "labwc-app//app-bwrap")):
    reject("unexpected AppArmor confinement label")
  if args.len > 0 and args[0]=="--chatgpt-capture":
    runChatgptCapture(args)
  if args.len > 0 and args[0]=="--session-reentry":
    if matchesConfinementBase(label, "labwc-app//app-bwrap"):
      reject("nested sandbox cannot reenter named session")
    if nativeNamedRequest(args): runNamedPreparation(args)
    reject("invalid named session reentry request")
  when defined(webappEnabled):
    if args.len > 0 and args[0] == "--webapp-reentry":
      if not matchesConfinementBase(label, "labwc-app") and not isUnconfinedOrAbsent(label):
        reject("webapp reentry requires labwc-app confinement")
      runWebAppPreparation(args)
  for marker in markers:
    if getEnv(marker).len != 0: reject("nested session marker forbidden")
  let request = parseRequest(args)
  runPublicLaunch(@["--desktop-launch",request.id,request.action,"--"] & request.payload)

try:
  main()
except CatchableError as exc:
  stderr.writeLine("labwc-app: " & exc.msg)
  quit(1)
