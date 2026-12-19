## Native-only preferences format. Invalid bytes remain untouched in
## read-only mode; no alternate format or conversion is supported.
import std/[json, math, sets]
import bounded_json
import contract, navigation, writer

type
  Preferences* = object
    bookmarks*, recents*: seq[string]
    recentLimit*, textSize*, width*, height*: int
    appearance*: string
    maximized*: bool
    lastTopic*: string
    history*: History

const
  StateLimits = JsonLimits(bytes: MaxStateBytes, depth: 5, nodes: 4096,
    members: 256, stringBytes: 400)
  PreferenceSchema* = "org.labwc.Help.preferences"
  StateKeys = ["schema", "version", "bookmarks", "recents", "recent_limit", "text_size",
    "appearance", "width", "height", "maximized", "last_topic", "history",
    "history_position"]

func defaultPreferences*(): Preferences =
  Preferences(recentLimit: 12, textSize: 100, width: 1060, height: 760,
    appearance: "system", history: History(position: -1))

proc stateTopic(node: JsonNode; allowEmpty = false): string =
  if node == nil or node.kind != JString: invalid("invalid state topic")
  result = node.getStr()
  if not (allowEmpty and result.len == 0) and not validTopic(result):
    invalid("invalid state topic")

proc knownList(node: JsonNode; maximum: int; topics: HashSet[string]): seq[string] =
  requireArray(node, 0, maximum)
  var seen = initHashSet[string]()
  for entry in node:
    let id = stateTopic(entry)
    if id in topics and id notin seen:
      seen.incl(id)
      result.add(id)

proc scrollValue(node: JsonNode): float64 =
  case node.kind
  of JInt: result = float64(requireInt(node, 0, 1_000_000))
  of JFloat: result = node.getFloat()
  else: invalid("invalid state scroll")
  if classify(result) in {fcNan, fcInf, fcNegInf} or
      result < 0 or result > 1_000_000: invalid("invalid state scroll")

proc decodePreferences*(raw: string; topics: HashSet[string]): Preferences =
  let data = strictJson(raw, StateLimits)
  exactKeys(data, StateKeys)
  if requireText(data["schema"], 1, 64) != PreferenceSchema:
    invalid("invalid native preference schema")
  discard requireInt(data["version"], 1, 1)
  result = defaultPreferences()
  result.bookmarks = knownList(data["bookmarks"], 256, topics)
  result.recents = knownList(data["recents"], 50, topics)
  result.recentLimit = requireInt(data["recent_limit"], 0, 50)
  result.textSize = requireInt(data["text_size"], 80, 180)
  result.width = requireInt(data["width"], 320, 3840)
  result.height = requireInt(data["height"], 360, 2160)
  result.appearance = requireText(data["appearance"], 1, 6)
  if result.appearance notin ["system", "light", "dark"]: invalid("invalid state appearance")
  result.maximized = requireBool(data["maximized"])
  let id = stateTopic(data["last_topic"], true)
  if id in topics: result.lastTopic = id
  if result.recents.len > result.recentLimit: result.recents.setLen(result.recentLimit)
  let history = data["history"]
  requireArray(history, 0, 100)
  let position = requireInt(data["history_position"], -1, history.len - 1)
  for i in 0..<history.len:
    let entry = history[i]
    requireArray(entry, 2, 2)
    let id = stateTopic(entry[0], true)
    let scroll = scrollValue(entry[1])
    if id.len == 0 or id in topics:
      let page = if id.len == 0: PageRef(kind: homePage) else: PageRef(kind: guidePage, id: id)
      result.history.entries.add(HistoryEntry(page: page, scroll: scroll))
      if i <= position: result.history.position = result.history.entries.high

proc diskHistory*(history: History): tuple[entries: JsonNode, position: int] =
  result.entries = newJArray()
  result.position = -1
  for i, entry in history.entries:
    if entry.page.kind in {homePage, guidePage}:
      let id = if entry.page.kind == homePage: "" else: entry.page.id
      result.entries.add(%*[id, safeScroll(entry.scroll)])
      if i <= history.position: result.position = result.entries.len - 1

proc encodePreferences*(prefs: Preferences; topics: HashSet[string]): string =
  let history = diskHistory(prefs.history)
  let data = %*{"schema": PreferenceSchema, "version": 1, "bookmarks": prefs.bookmarks, "recents": prefs.recents,
    "recent_limit": prefs.recentLimit, "text_size": prefs.textSize,
    "appearance": prefs.appearance, "width": prefs.width, "height": prefs.height,
    "maximized": prefs.maximized, "last_topic": prefs.lastTopic,
    "history": history.entries, "history_position": history.position}
  result = $data & "\n"
  # Reject a programming error before any durable mutation; never truncate JSON.
  let checked = decodePreferences(result, topics)
  if checked.bookmarks != prefs.bookmarks or checked.recents != prefs.recents or
      checked.lastTopic != prefs.lastTopic: invalid("invalid preference topic projection")

proc mergeStartupRecents*(stored: var Preferences; session: Preferences;
    topics: HashSet[string]) =
  ## Early visits happened after the on-disk snapshot. Retain their order
  ## but honor the user's durable limit, including zero.
  if session.lastTopic in topics: stored.lastTopic = session.lastTopic
  var recent: seq[string]
  var seen = initHashSet[string]()
  for source in [session.recents, stored.recents]:
    for id in source:
      if recent.len >= stored.recentLimit: break
      if id in topics and id notin seen:
        seen.incl(id)
        recent.add(id)
  stored.recents = move(recent)
