## Separately compiled fixture. Run ONLY as an ordinary account in the
## approved disposable target guest; all paths are fixed in an empty fixture
## directory. No real desktop service, root helper or installed config access.
import std/[options, os, strutils]
import posix
import bounded_json, safe_fs, journal, effects, bounded_transport,
  root_appearance, wallpaper_plan

when not defined(appearanceTransportFixture):
  {.error: "effects_test is an isolated fixture, not a production executable".}

const
  Token = "0123456789abcdef0123456789abcdef"
  A = ".config/fuzzel/base.ini"
  B = ".config/foot/foot.ini"

template rejectsData(body: untyped) =
  block:
    var rejected = false
    try:
      body
    except DataError:
      rejected = true
    doAssert rejected

template rejectsFs(body: untyped) =
  block:
    var rejected = false
    try:
      body
    except FsFailure:
      rejected = true
    doAssert rejected

template transportError(expected: TransportKind; body: untyped) =
  block:
    var rejected = false
    try:
      body
    except TransportFailure as e:
      doAssert e.kind == expected
      rejected = true
    doAssert rejected

proc journalFixtures() =
  let raw = """{"schema":1,"token":"0123456789abcdef0123456789abcdef","phase":"prepared","old":{".config/fuzzel/base.ini":"b2xk"},"new":{".config/fuzzel/base.ini":"bmV3"},"greeter":false,"dockRunning":false,"filesStarted":true}"""
  let value = parseJournal(raw, accountFields)
  doAssert value.images.len == 1 and value.images[0].before == some("old")
  doAssert value.images[0].after == some("new") and value.filesStarted
  doAssert encodeJournal(parseJournal(encodeJournal(value), accountFields)) == encodeJournal(value)
  # Missing current effect metadata must not be interpreted as a transaction.
  for bad in [
      raw.replace(",\"filesStarted\":true", ""),
      raw.replace(",\"greeter\":false", ""),
      raw.replace(",\"dockRunning\":false", ""),
      raw.replace("\"schema\":1", "\"schema\":1,\"schema\":1"),
      raw.replace(A, "../outside"),
      raw.replace("b2xk", "b2xk="),
      raw.replace("\"greeter\":false", "\"greeter\":\"false\""),
      raw.replace("\"phase\":\"prepared\"", "\"phase\":\"unknown\""),
      raw.replace("\"phase\":\"prepared\"", "\"phase\":\"committed\"").replace("\"filesStarted\":true", "\"filesStarted\":false"),
      raw.replace("\"greeter\":false", "\"greeter\":false,\"untrusted\":true")]:
    rejectsData:
      discard parseJournal(bad, accountFields)
  let theme = raw[0..^2] & ",\"oldSettings\":null,\"newSettings\":null}"
  let themeJournal = parseJournal(theme, accountTheme)
  doAssert encodeJournal(parseJournal(encodeJournal(themeJournal), accountTheme)) ==
    encodeJournal(themeJournal)
  for bad in [theme.replace(",\"oldSettings\":null", ""),
      theme.replace(",\"newSettings\":null", "")]:
    rejectsData:
      discard parseJournal(bad, accountTheme)
  doAssert allowedImage(accountFields, A & ".internal")
  doAssert not allowedImage(accountFields, ".config/gtk-4.0/gtk.css.external")
  doAssert allowedImage(accountTheme, UserStatePath)
  doAssert not allowedImage(accountFields, UserStatePath)
  let root = """{"schema":1,"token":"0123456789abcdef0123456789abcdef","phase":"prepared","old":{"gtkgreet.css":"b2xk"},"new":{"gtkgreet.css":"bmV3"},"caller":1000,"kind":"fields"}"""
  let greeter = parseJournal(root, rootGreeter)
  doAssert greeter.caller == 1000 and greeter.greeterKind == greeterFields
  for bad in [root.replace("\"caller\":1000", "\"caller\":0"),
      root.replace("gtkgreet.css", A),
      root.replace("\"kind\":\"fields\"", "\"kind\":\"wallpaper\"")]:
    rejectsData:
      discard parseJournal(bad, rootGreeter)
  rejectsData:
    discard parseJournal(root, rootWallpaper)

proc filesystemFixtures(home: var Tree; base: string) =
  doAssert home.read("missing").isNone
  rejectsFs:
    discard home.read("../outside")
  rejectsFs:
    discard home.read("/etc/passwd")
  home.mkdir(".config/fuzzel")
  home.mkdir(".config/foot")
  home.mkdir(".config/labwc")
  home.mkdir(".local/state/labwc-appearance")
  home.replaceExpected(A, none(string), some("old"), mode = 0o644)
  home.replaceExpected(B, none(string), some("old"))
  doAssert home.read(A, exactMode = 0o644) == some("old")
  rejectsFs:
    home.replaceExpected(A, none(string), some("conflict"))
  rejectsFs:
    home.replaceExpected(A, some("stale"), some("conflict"))
  doAssert home.read(A) == some("old")
  rejectsFs:
    discard home.read(A, limit = 2)
  rejectsFs:
    discard home.read(A, exactMode = 0o600)
  doAssert posix.symlink((base / A).cstring, (base / "symbolic").cstring) == 0
  rejectsFs:
    discard home.read("symbolic")
  rejectsFs:
    home.replaceExpected("symbolic", some("old"), some("conflict"))
  doAssert posix.unlink((base / "symbolic").cstring) == 0
  doAssert posix.link((base / A).cstring, (base / "hardlink").cstring) == 0
  rejectsFs:
    discard home.read(A)
  rejectsFs:
    home.replaceExpected("hardlink", some("old"), some("conflict"))
  doAssert posix.unlink((base / "hardlink").cstring) == 0
  doAssert posix.mkfifo((base / "fifo").cstring, Mode(0o600)) == 0
  rejectsFs:
    discard home.read("fifo")
  doAssert posix.unlink((base / "fifo").cstring) == 0
  home.replaceExpected("empty", none(string), some(""))
  doAssert home.read("empty") == some("")
  home.replaceExpected("empty", some(""), none(string))
  doAssert home.read("empty").isNone

proc makeJournal(before = "old"; after = "new"): Journal =
  Journal(scope: accountFields, phase: prepared, token: Token, filesStarted: false,
    images: @[ImagePair(path: A, before: some(before), after: some(after)),
              ImagePair(path: B, before: some(before), after: some(after))])

proc recoveryFixtures(home: var Tree) =
  var lease = home.lock(UserLockPath)
  home.verifyFor(lease, UserLockPath)
  var wrong = home.lock("wrong.lock")
  rejectsFs:
    discard beginJournal(home, wrong, makeJournal())
  wrong.close()
  var busy = false
  try:
    var other = home.lock(UserLockPath)
    other.close()
  except FsFailure as e:
    doAssert e.kind == fsBusy
    busy = true
  doAssert busy
  # In-memory phase must not be trusted without exact durable bytes.
  var pending = beginJournal(home, lease, makeJournal())
  var forged = pending
  forged.journal.filesStarted = true
  rejectsData:
    applyAccountImages(home, lease, forged)
  rejectsData:
    applyAccountImages(home, lease, pending)
  beginWrites(home, lease, pending)
  home.replaceExpected(A, some("old"), some("new")) # interrupted after first file
  home.replaceExpected(B, some("old"), some("external edit"))
  rejectsData:
    rollbackAccountImages(home, lease, pending)
  doAssert home.read(A) == some("new") and home.read(B) == some("external edit")
  doAssert accountPending(home).isSome
  home.replaceExpected(B, some("external edit"), some("old"))
  let recovered = accountPending(home).get()
  rollbackAccountImages(home, lease, recovered)
  finishAccount(home, lease, recovered, Completion())
  doAssert home.read(A, exactMode = 0o644) == some("old")
  doAssert home.read(B) == some("old") and accountPending(home).isNone

  # Before writes start, an ordinary service's shutdown save must survive.
  var dock = makeJournal()
  dock.dockRunning = true
  pending = beginJournal(home, lease, dock)
  home.replaceExpected(A, some("old"), some("shutdown save"))
  rollbackAccountImages(home, lease, pending)
  rejectsData:
    finishAccount(home, lease, pending, Completion())
  finishAccount(home, lease, pending, Completion(dockRestored: true))
  doAssert home.read(A) == some("shutdown save")
  home.replaceExpected(A, some("shutdown save"), some("old"))

  # Simulate root acknowledgement and dock restoration explicitly; no
  # privileged action or service is invoked by this fixture.
  var both = makeJournal()
  both.greeter = true
  both.dockRunning = true
  pending = beginJournal(home, lease, both)
  beginWrites(home, lease, pending)
  applyAccountImages(home, lease, pending)
  decideCommit(home, lease, pending)
  let committedEvidence = accountPending(home).get()
  doAssert committedEvidence.journal.phase == committed
  rejectsData:
    rollbackAccountImages(home, lease, committedEvidence)
  rejectsData:
    finishAccount(home, lease, committedEvidence, Completion(dockRestored: true))
  rejectsData:
    finishAccount(home, lease, committedEvidence, Completion(rootFinalized: true))
  finishAccount(home, lease, committedEvidence,
    Completion(rootFinalized: true, dockRestored: true))
  doAssert home.read(A, exactMode = 0o644) == some("new")
  doAssert home.read(B) == some("new") and accountPending(home).isNone
  lease.close()

proc wallpaperRecoveryFixtures(home: var Tree; base: string) =
  # Private ordinary-account fixture trees model the root coordinator's
  # file effects without executing a privileged binary or touching /etc.
  home.mkdir("greeter-state")
  home.mkdir("greeter-config")
  var state = openTree(base / "greeter-state", uint32(getuid()), privateRoot = true)
  var config = openTree(base / "greeter-config", uint32(getuid()), privateRoot = true)
  var lease = state.lock(RootLockPath)
  const css = "window { color: #123456; background-image: none; }\n"
  const power = "window { color: white; }\n"
  const image = "\x89PNG\r\n\x1a\nfixture-wallpaper"
  const otherImage = "\x89PNG\r\n\x1a\nfixture-next-wallpaper"
  let name = wallpaperName(image)
  let orphan = "waypaper-wallpaper-" & repeat("1", 64) & ".png"
  config.replaceExpected("gtkgreet.css", none(string), some(css), mode = 0o644)
  config.replaceExpected("gtkgreet-power.css", none(string), some(power), mode = 0o644)
  config.replaceExpected(orphan, none(string), some(image), mode = 0o644)
  config.replaceExpected("administrator.png", none(string), some(image), mode = 0o644)
  publishWallpaper(state, config, lease, "/etc/greetd", image)
  let styled = renderWallpaper(css, "/etc/greetd", name)
  doAssert config.read("gtkgreet.css") == some(styled)
  doAssert config.read("gtkgreet-power.css") == some(power)
  doAssert config.read(name) == some(image) and config.read(orphan).isNone
  doAssert config.read("administrator.png") == some(image)
  doAssert rootPending(state).isNone
  publishWallpaper(state, config, lease, "/etc/greetd", image)
  doAssert config.read("gtkgreet.css") == some(styled)

  let candidate = renderWallpaper(styled, "/etc/greetd", wallpaperName(otherImage))
  let record = Journal(scope: rootWallpaper, phase: prepared, token: Token,
    images: @[ImagePair(path: "gtkgreet.css", before: some(styled), after: some(candidate))])
  let pending = beginJournal(state, lease, record)
  # An outside edit after a lost publication result must not be overwritten.
  let external = "window { color: red; }\n"
  config.replaceExpected("gtkgreet.css", some(styled), some(external), mode = 0o644)
  rejectsData:
    publishWallpaper(state, config, lease, "/etc/greetd", otherImage)
  doAssert config.read("gtkgreet.css") == some(external)
  doAssert state.read(RootWallpaperPath) == some(pending.raw)
  # Simulate the prepared write becoming observable and allow exact rollback
  # followed by a new authenticated operation in the fixture.
  config.replaceExpected("gtkgreet.css", some(external), some(candidate), mode = 0o644)
  publishWallpaper(state, config, lease, "/etc/greetd", otherImage)
  doAssert config.read("gtkgreet.css") == some(candidate)
  doAssert config.read(wallpaperName(otherImage)) == some(otherImage)
  doAssert rootPending(state).isNone
  # Another greeter coordinator owns pending evidence; wallpaper must refuse.
  let foreign = Journal(scope: rootGreeter, phase: prepared, token: Token,
    caller: 1000, greeterKind: greeterFields,
    images: @[ImagePair(path: "gtkgreet.css", before: some(candidate), after: some(styled))])
  let retained = beginJournal(state, lease, foreign)
  rejectsData:
    publishWallpaper(state, config, lease, "/etc/greetd", image)
  doAssert config.read("gtkgreet.css") == some(candidate)
  doAssert state.read(RootGreeterPath) == some(retained.raw)
  finishRoot(state, config, lease, retained, false)
  doAssert rootPending(state).isNone
  lease.close()

proc transportFixtures() =
  transportError(transportFailed):
    discard authenticatedCaller()
  # Direct input limits and absolute deadline on an open but idle writer.
  var descriptors: array[0..1, cint]
  doAssert posix.pipe(descriptors) == 0
  let payload = "abc"
  doAssert posix.write(descriptors[1], cast[pointer](payload.cstring), payload.len) == payload.len
  discard posix.close(descriptors[1])
  doAssert readRequest(descriptors[0], 3, 1000) == payload
  discard posix.close(descriptors[0])
  doAssert posix.pipe(descriptors) == 0
  doAssert posix.write(descriptors[1], cast[pointer](payload.cstring), payload.len) == payload.len
  discard posix.close(descriptors[1])
  transportError(transportLimit):
    discard readRequest(descriptors[0], 2, 1000)
  discard posix.close(descriptors[0])
  doAssert posix.pipe(descriptors) == 0
  transportError(transportDeadline):
    discard readRequest(descriptors[0], 4, 100)
  discard posix.close(descriptors[0])
  discard posix.close(descriptors[1])

  let large = repeat("a\0b\n", 32768)
  let echoResult = fixtureCommand("--child-echo", large, 10000, 256 * 1024)
  doAssert echoResult.status == 0 and echoResult.output == large and echoResult.diagnostics == "fixture"
  let exited = fixtureCommand("--child-exit", "", 10000, 1024)
  doAssert exited.status == 7
  doAssert fixtureCommand("--child-exit", large, 10000, 1024).status == 7
  transportError(transportFailed):
    discard fixtureCommand("--child-success-early", repeat("z", 2 * 1024 * 1024), 10000, 1024)
  transportError(transportLimit):
    discard fixtureCommand("--child-overflow", "", 10000, 4096)
  transportError(transportDeadline):
    discard fixtureCommand("--child-timeout", "", 100, 1024)
  transportError(transportDeadline):
    discard fixtureCommand("--child-descendant", "", 1000, 1024)
  doAssert fixtureCommand("--child-exit", "", 10000, 1024).status == 7

proc main() =
  doAssert getuid() != 0 and getuid() == geteuid()
  if paramCount() == 1:
    case paramStr(1)
    of "--child-echo":
      stdout.write(readRequest(0, MaxRequestBytes, 5000))
      stderr.write("fixture")
      quit(0)
    of "--child-overflow":
      stdout.write(repeat("a", 65536))
      quit(0)
    of "--child-timeout":
      sleep(5000)
      quit(0)
    of "--child-descendant":
      let pid = posix.fork()
      doAssert pid >= 0
      if pid == 0: sleep(10000) # inherits stdout; runner must clean its group
      quit(0)
    of "--child-exit": quit(7)
    of "--child-success-early": quit(0)
    else: quit(64)
  if paramCount() != 0: quit(64)
  let base = getCurrentDir() / "fixture_fs"
  var home = openTree(base, uint32(getuid()), privateRoot = true)
  for kind, path in walkDir(base):
    quit("fixture_fs must be newly staged and empty", 64)
  journalFixtures()
  filesystemFixtures(home, base)
  recoveryFixtures(home)
  wallpaperRecoveryFixtures(home, base)
  transportFixtures()

when isMainModule:
  main()
