## Headless fixture executable; do not install as a public Help command.
## Execute only in the repository's approved isolated native test environment.
import std/[sets, unittest, json, strutils]
import bounded_json, sha256_identity
import contract, content, navigation, writer, preferences, manifest, account, theme

suite "Help public and pure contracts":
  test "exact topic grammar":
    check parseRequest([]).kind == requestActivate
    check parseRequest(["--topic", "start.help"]).kind == requestTopic
    for id in ["start", ".help", "start.Help", "a..b", "a.b.c.d.e", "a.b/"]:
      check not validTopic(id)
    check parseRequest(["--topic", "a.b", "--help"]).kind == requestInvalid
  test "Help confinement requires the exact enforcing AppArmor domain":
    for (domain, name) in [(helpSubmitDomain, "labwc-help-submit"),
        (helpReentryDomain, "labwc-session-dispatch"), (helpUiDomain, "labwc-help-ui")]:
      check validHelpConfinementLabel(name & " (enforce)\n", domain)
      for rejected in ["", "unconfined\n", name & " (complain)\n",
          name & " (kill)\n", name & " (enforce)", name & " (enforce)\n\0",
          name & "//other (enforce)\n", name & "//&other (enforce)\n",
          "other (enforce)\n", name & " (enforce)\nother\n"]:
        check not validHelpConfinementLabel(rejected, domain)
      for (other, otherName) in [(helpSubmitDomain, "labwc-help-submit"),
          (helpReentryDomain, "labwc-session-dispatch"), (helpUiDomain, "labwc-help-ui")]:
        if other != domain:
          check not validHelpConfinementLabel(otherName & " (enforce)\n", domain)
  test "Help activation requires actual managed unit membership":
    const run = "0123456789abcdef0123456789abcdef"
    const prefix = "/user.slice/user-1000.slice/user@1000.service/app.slice/"
    let accepted = prefix & "labwc-native-help-" & run & ".service"
    check admittedSessionCgroup("0::" & accepted & "\n", "help") == accepted
    check admittedHelpCgroup("0::" & accepted & "\n", 1000) == accepted
    for wrong in ["/other.slice/" & "labwc-native-help-" & run & ".service",
        prefix.replace("1000", "1001") & "labwc-native-help-" & run & ".service",
        prefix & "nested.slice/labwc-native-help-" & run & ".service"]:
      expect ValueError:
        discard admittedHelpCgroup("0::" & wrong & "\n", 1000)
    expect ValueError:
      discard admittedHelpCgroup("0::" & accepted & "\n", 0)
    for bad in [prefix & "labwc-native-agenda-" & run & ".service",
        prefix & "labwc-native-help-123.service", prefix & "other.scope",
        prefix & "labwc-native-help-" & run & ".scope"]:
      expect ValueError:
        discard admittedSessionCgroup("0::" & bad & "\n", "help")
    expect ValueError:
      discard admittedSessionCgroup("0::" & accepted & "\n0::" & accepted & "\n", "help")
  test "strict typed blocks":
    check parseGuide("""{"version":1,"blocks":[{"type":"code","text":"a\nb"}]}""").blocks[0].text == "a\nb"
    expect DataError:
      discard parseGuide("""{"version":1,"blocks":[{"type":[]}]}""")
    expect DataError:
      discard parseGuide("""{"version":1,"version":1,"blocks":[]}""")
    expect UnsupportedGuide:
      discard parseGuide("""{"version":1,"blocks":[{"type":"image","path":"images/a.png","alt":"a"}]}""")
  test "invalid navigation never enters history":
    let topics = toHashSet(["a.b", "a.c"])
    let categories = toHashSet(["start"])
    var nav = newNavigation()
    check nav.visit(PageRef(kind: guidePage, id: "a.b"), 0, topics, categories)
    check not nav.visit(PageRef(kind: guidePage, id: "a.x"), 10, topics, categories)
    check nav.history.entries.len == 1
    nav.clearHistory()
    nav.remember(50)
    check nav.history.entries.len == 0
    check nav.current.id == "a.b"
  test "durable A pending B latest A":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("B")
    check w.submit("A")
    check not w.beginSave(job, expected)
    check w.acknowledged == 2
  test "active A pending B latest A":
    var w = newWriter("old")
    var job: Snapshot
    var expected: string
    check w.submit("A")
    check w.beginSave(job, expected)
    check w.submit("B")
    check w.submit("A")
    check w.complete(job.generation, saveCommitted)
    check not w.beginSave(job, expected)
    check w.acknowledged == 3
  test "active B must write latest A despite originally durable A":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("B")
    check w.beginSave(job, expected)
    check w.submit("A")
    check w.complete(job.generation, saveCommitted)
    check w.beginSave(job, expected)
    check expected == "B"
    check job.bytes == "A"
    check w.complete(job.generation, saveCommitted)
    check w.settled
  test "uncertain outcome blocks replay":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("B")
    check w.beginSave(job, expected)
    check not w.complete(job.generation + 1, saveCommitted)
    check w.complete(job.generation, saveUnknown)
    check w.blocked
    check not w.submit("C")
    check not w.beginSave(job, expected)
    check w.acknowledged == 0

  test "native state filters removed topics and maps cursor":
    let topics = toHashSet(["a.b", "a.c"])
    let data = parseJson(encodePreferences(defaultPreferences(), topics))
    data["bookmarks"] = %*["a.b", "a.x"]
    data["recents"] = %*["a.x", "a.b"]
    data["history"] = parseJson("""[["a.x",1],["a.b",2],["a.c",3]]""")
    data["history_position"] = %1
    let prefs = decodePreferences($data, topics)
    check prefs.recents == @["a.b"]
    check prefs.bookmarks == @["a.b"]
    check prefs.history.position == 0
    check prefs.history.entries[0].page.id == "a.b"
    check decodePreferences(encodePreferences(prefs, topics), topics).history.position == 0
  test "only the complete native preference schema is accepted":
    let topics = toHashSet(["a.b"])
    let raw = encodePreferences(defaultPreferences(), topics)
    check encodePreferences(decodePreferences(raw, topics), topics) == raw
    let data = parseJson(raw)
    check data["schema"].getStr() == PreferenceSchema
    expect DataError:
      discard decodePreferences("""{"version":1,"bookmarks":["a.b"]}""", topics)
    data["schema"] = %"foreign"
    expect DataError: discard decodePreferences($data, topics)
    data["schema"] = %PreferenceSchema
    data["version"] = %2
    expect DataError: discard decodePreferences($data, topics)
    data["version"] = %1
    data["extension"] = %true
    expect DataError: discard decodePreferences($data, topics)
    data.delete("extension")
    data.delete("width")
    expect DataError: discard decodePreferences($data, topics)
    data["width"] = %1060
    data["history"] = parseJson("""[["a.b",1]]""")
    data["history_position"] = %2
    expect DataError: discard decodePreferences($data, topics)
    data["history"] = parseJson("""[["a.b",1e99]]""")
    data["history_position"] = %0
    expect DataError: discard decodePreferences($data, topics)
  test "native navigation bounds its timeline and preserves the cursor":
    var nav = newNavigation()
    var topics = initHashSet[string]()
    let categories = initHashSet[string]()
    for i in 0..<140:
      let id = "desktop.topic-" & $i
      topics.incl(id)
      check nav.visit(PageRef(kind: guidePage, id: id), float64(i), topics, categories)
    check nav.history.entries.len == 100
    check nav.history.position == 99
    check nav.current.id == "desktop.topic-139"
    check not nav.moveHistory(1, 0)
    check nav.moveHistory(-1, 12)
    check nav.current.id == "desktop.topic-138"
    check nav.history.entries[^1].scroll == 12
  test "invalid decorative icon metadata is discarded":
    for node in [parseJson("""["invalid"]"""), %"../foreign", %"bad/icon", %123]:
      check decorativeIcon(node) == ""
    check decorativeIcon(%"help-browser") == "help-browser"
  test "special pages are never written to native history":
    let topics = toHashSet(["a.b"])
    var prefs = defaultPreferences()
    prefs.history.entries = @[HistoryEntry(page: PageRef(kind: guidePage, id: "a.b")),
      HistoryEntry(page: PageRef(kind: bookmarksPage))]
    prefs.history.position = 1
    let restored = decodePreferences(encodePreferences(prefs, topics), topics)
    check restored.history.entries.len == 1
    check restored.history.position == 0

  test "manifest must have sorted unique bounded exact members":
    let raw = "test document"
    let digest = sha256Hex(raw)
    let members = %*[
      {"path": "articles/a.b.json", "size": raw.len, "sha256": digest},
      {"path": "catalog.json", "size": raw.len, "sha256": digest},
      {"path": "theme.json", "size": raw.len, "sha256": digest}]
    let manifest = parseManifest($(%*{"version": 1, "files": members}))
    check manifest.verify("articles/a.b.json", raw)
    check not manifest.verify("articles/a.b.json", "test corrupted")
    check not manifest.verify("articles/a.c.json", raw)
    manifest.verifyClosure(Catalog(topics: @[Topic(file: "articles/a.b.json")]))
    expect DataError:
      manifest.verifyClosure(Catalog(topics: @[Topic(file: "articles/a.c.json")]))
    members.add(members[0])
    expect DataError:
      discard parseManifest($(%*{"version": 1, "files": members}))

  test "late state admission retains forward navigation and remaps pending cursor":
    let old = History(entries: @[
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.old")),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.b")),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.abandoned"))], position: 1)
    let session = History(entries: @[
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.b"), scroll: 12),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.c")),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.d"))], position: 1)
    let merged = mergeStartupHistory(old, session)
    check merged.sessionIndices == @[1, 2, 3]
    check merged.history.position == 2
    check merged.history.entries[1].scroll == 12
    check merged.history.entries[3].page.id == "a.d"
    check merged.history.entries.len == 4
    check mergeStartupHistory(old, History(position: -1)).history == old

  test "late history trim never discards a session cursor":
    var old = History(position: 99)
    for i in 0..<100:
      old.entries.add(HistoryEntry(page: PageRef(kind: guidePage, id: "a.old")))
    let session = History(entries: @[
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.b")),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.c"))], position: 0)
    let merged = mergeStartupHistory(old, session)
    check merged.history.entries.len == 100
    check merged.sessionIndices == @[98, 99]
    check merged.history.position == 98

  test "early recents merge in temporal order within the durable preference":
    let topics = toHashSet(["a.b", "a.c", "a.d"])
    var saved = defaultPreferences()
    saved.recents = @["a.c", "a.d"]
    saved.recentLimit = 2
    var early = defaultPreferences()
    early.lastTopic = "a.b"
    early.recents = @["a.b", "a.c"]
    saved.mergeStartupRecents(early, topics)
    check saved.recents == @["a.b", "a.c"]
    check saved.lastTopic == "a.b"
    saved.recentLimit = 0
    saved.mergeStartupRecents(early, topics)
    check saved.recents.len == 0
    check saved.lastTopic == "a.b"

  test "clear while an admitted article is in flight does not recreate history":
    let topics = toHashSet(["a.b", "a.c"])
    let categories = toHashSet(["start"])
    var nav = newNavigation()
    check nav.visit(PageRef(kind: guidePage, id: "a.b"), 0, topics, categories)
    check not nav.visitWithoutHistory(PageRef(kind: guidePage, id: "a.c"), topics, categories)
    nav.clearHistory()
    check not nav.visitWithoutHistory(PageRef(kind: guidePage, id: "a.invalid"), topics, categories)
    check nav.visitWithoutHistory(PageRef(kind: guidePage, id: "a.c"), topics, categories)
    nav.remember(100)
    check nav.current.id == "a.c"
    check nav.history.position == -1
    check nav.history.entries.len == 0
    check nav.cleared
    check nav.visit(PageRef(kind: guidePage, id: "a.c"), 0, topics, categories)
    check nav.history.entries.len == 1

  test "precommit failure settles a return to the durable generation":
    for outcome in [saveBusy, savePrecommitFailure]:
      var w = newWriter("A")
      var job: Snapshot
      var expected: string
      check w.submit("B")
      check w.beginSave(job, expected)
      check w.submit("A")
      w.close()
      check w.complete(job.generation, outcome)
      check w.settled
      check w.acknowledged == 2
      check w.outcome == saveUnchanged
      check not w.beginSave(job, expected)

  test "uncertain failure cannot acknowledge a return to older bytes":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("B")
    check w.beginSave(job, expected)
    check w.submit("A")
    check w.complete(job.generation, saveUnknown)
    check w.blocked
    check w.acknowledged == 0

  test "published theme requires exact roles and bounded valid decoration":
    var icons = newJObject()
    for role in ["application", "back", "bookmark", "bookmark-empty", "copy", "error",
                 "forward", "home", "menu", "recents", "search"]:
      icons[role] = %"fixture-icon"
    var data = %*{"version": 1, "icons": icons, "font_family": "Sans", "list_marker": "•"}
    validatePublishedTheme($data)
    check decodeTheme($data).icon("home") == "fixture-icon"
    icons["home"] = %"../foreign"
    expect DataError:
      validatePublishedTheme($data)
    check decodeTheme($data).icon("home") == ""
    check decodeTheme($data).icon("back") == "fixture-icon"
    icons["home"] = %"fixture-icon"
    icons["unexpected"] = %"fixture-icon"
    expect DataError:
      validatePublishedTheme($data)
    icons.delete("unexpected")
    icons.delete("home")
    expect DataError:
      validatePublishedTheme($data)
    check decodeTheme($data).icon("home") == ""
    icons["home"] = %"fixture-icon"
    data["list_marker"] = %"bad\nmarker"
    expect DataError:
      validatePublishedTheme($data)
    check decodeTheme($data).listMarker == fallbackTheme().listMarker
    data["list_marker"] = %"•"
    data["font_family"] = %"bad\tfont"
    expect DataError:
      validatePublishedTheme($data)
    check decodeTheme($data).icon("home") == "fixture-icon"

  test "transport loss during a write cannot settle an older durable intent":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("B")
    check w.beginSave(job, expected)
    check w.submit("A")
    w.failTransport()
    check not w.writing
    check w.blocked
    check w.outcome == saveUnknown
    check w.acknowledged == 0
    check not w.complete(job.generation, saveCommitted)
    check not w.beginSave(job, expected)

  test "transport loss without an active write prevents any later replay":
    var w = newWriter("A")
    var job: Snapshot
    var expected: string
    check w.submit("A")
    check w.acknowledged == 1
    w.failTransport()
    check w.blocked
    check not w.writing
    check not w.submit("B")
    check not w.beginSave(job, expected)

  test "adopted saved cursor is a coherent logical recovery target":
    let topics = toHashSet(["a.b", "a.c"])
    let categories = toHashSet(["start"])
    let stored = History(entries: @[
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.b"), scroll: 90),
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.c"), scroll: 120)], position: 0)
    var nav = newNavigation()
    nav.adoptStoredHistory(stored)
    check nav.current.id == "a.b"
    check nav.hasCurrentHistory
    check nav.history.entries[0].scroll == 90
    check not nav.selectHistory(PageRef(kind: guidePage, id: "a.c"), 0)
    check nav.history == stored
    check nav.visit(PageRef(kind: homePage), 90, topics, categories)
    check nav.current.kind == homePage
    check nav.hasCurrentHistory
    check nav.history.entries.len == 2
    check nav.history.entries[0].page.id == "a.b"

  test "invalid explicit destination leaves adopted cursor untouched":
    let topics = toHashSet(["a.b"])
    let categories = toHashSet(["start"])
    let stored = History(entries: @[
      HistoryEntry(page: PageRef(kind: guidePage, id: "a.b"), scroll: 91)], position: 0)
    var nav = newNavigation()
    nav.adoptStoredHistory(stored)
    check not nav.visit(PageRef(kind: guidePage, id: "a.invalid"), 0, topics, categories)
    check nav.current.id == "a.b"
    check nav.hasCurrentHistory
    check nav.history == stored
