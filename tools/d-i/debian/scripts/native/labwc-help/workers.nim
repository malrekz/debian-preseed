## Two Nim-created lanes. Thread-local models and capabilities never cross
## the ABI; messages own independent bounded bytes. GTK calls are absent.
import std/[json, sets, tables]
import bounded_json
from safe_fs import FsFailure
import assets, content, markup, search_index, mailbox, preferences, state_store, writer, wire

type
  Loaded = object
    status: GuideStatus
    doc: Document
  ContentOwner = object
    reader: AssetReader
    catalog: Catalog
    positions: Table[string, int]
    loaded: Table[string, Loaded]
    index: SearchIndex
    indexed, indexFailed: bool
    hasQuery: bool
    pendingQuery: Message
    findTopic: string
    findIndex: FindIndex

proc ensureGuide(owner: var ContentOwner; id: string) =
  if id in owner.loaded or id notin owner.positions: return
  let entry = owner.catalog.topics[owner.positions[id]]
  let loaded = owner.reader.readGuide(entry)
  var item = Loaded(status: loaded.guide.status)
  if item.status == guideReady:
    try:
      item.doc = prepareDocument(loaded.guide, owner.catalog.topicIds)
    except DataError:
      item.status = guideInvalid
  owner.loaded[id] = move(item)

proc reply(lane: ptr Lane; request: Message; status: int; bytes = ""): bool =
  lane.publish(Message(kind: request.kind, generation: request.generation, status: status, bytes: bytes))

proc handleContent(owner: var ContentOwner; lane: ptr Lane; msg: Message): bool =
  if not lane.current(msg): return not lane.stopping
  # Probe is invoked synchronously on this owner only; never shared or stored.
  let cancelled = proc(): bool {.gcsafe.} = not lane.current(msg)
  case msg.kind
  of workArticle:
    if msg.bytes notin owner.positions:
      return lane.reply(msg, ord(guideMissing))
    owner.ensureGuide(msg.bytes)
    if cancelled(): return not lane.stopping
    if owner.findTopic != msg.bytes:
      owner.findIndex = FindIndex()
      owner.findTopic = ""
    let status = owner.loaded[msg.bytes].status
    if status != guideReady: return lane.reply(msg, ord(status))
    try:
      return lane.reply(msg, ord(guideReady), packDocument(owner.loaded[msg.bytes].doc))
    except DataError:
      return lane.reply(msg, ord(guideInvalid))
  of workQuery:
    if owner.indexFailed: return lane.reply(msg, 1)
    if not owner.indexed:
      owner.pendingQuery = msg
      owner.hasQuery = true
      return true
    try:
      return lane.reply(msg, 0, packResults(owner.index.search(msg.bytes, cancelled)))
    except DataError:
      return lane.reply(msg, 1)
  of workFind:
    try:
      let data = decodeWire(msg.bytes)
      exactKeys(data, ["id", "query"])
      let id = requireText(data["id"], 1, 100)
      if data["query"].kind != JString or id notin owner.positions:
        return lane.reply(msg, 1)
      owner.ensureGuide(id)
      if owner.loaded[id].status != guideReady: return lane.reply(msg, 1)
      if owner.findTopic != id:
        # Keep at most one map cache. Never assign a partially constructed
        # index when a newer generation cancels the build.
        owner.findIndex = FindIndex()
        owner.findTopic = ""
        owner.findIndex = buildFindIndex(owner.loaded[id].doc, cancelled)
        owner.findTopic = id
      return lane.reply(msg, 0, findDocument(owner.findIndex, data["query"].getStr(), cancelled))
    except DataError:
      return lane.reply(msg, 1)
  else: return false

proc contentThread*(lane: ptr Lane) {.thread.} =
  defer: lane.markDone()
  try:
    var start: Message
    if not lane.take(start) or start.kind != workInitialize: return
    var owner: ContentOwner
    owner.reader = openAssets(start.bytes)
    let admitted = owner.reader.readCatalog()
    owner.catalog = admitted.catalog
    owner.positions=initTable[string,int](max(1,owner.catalog.topics.len))
    owner.loaded=initTable[string,Loaded](max(1,owner.catalog.topics.len))
    for i, topic in owner.catalog.topics: owner.positions[topic.id] = i
    var themeRaw = ""
    try: themeRaw = owner.reader.readTheme()
    except FsFailure: discard
    if not lane.reply(start, 0, encodeWire(%*{"catalog": admitted.raw, "theme": themeRaw})): return
    # Prioritize the latest explicit article at each file boundary. Indexing
    # does not gate the first readable article, and never runs on GTK.
    var builder: IndexBuilder
    var request: Message
    # Corpus construction must progress despite rapid query changes, but
    # must cooperate with process shutdown inside a large article too.
    let stopped = proc(): bool {.gcsafe.} = lane.stopping
    for topic in owner.catalog.topics:
      if lane.stopping: return
      # Limit work at each boundary so repeated requests cannot indefinitely
      # postpone index construction.
      var serviced = 0
      while serviced < 4:
        if not lane.take(request, false): break
        inc serviced
        if not owner.handleContent(lane, request): return
      owner.ensureGuide(topic.id)
      if owner.loaded[topic.id].status == guideReady and not owner.indexFailed:
        # Reader serialization and find use typed blocks, never this
        # flattened duplicate. Transfer it exactly once to the index.
        try: builder.addDocument(topic, move(owner.loaded[topic.id].doc.visible), stopped)
        except DataError:
          if lane.stopping: return
          owner.indexFailed = true
          builder = IndexBuilder()
      # Also release the projection if indexing was disabled. The same
      # admitted typed blocks remain available without disk re-reading.
      owner.loaded[topic.id].doc.visible = ""
    if lane.stopping: return
    if not owner.reader.sameCatalog(admitted.raw):
      discard lane.publish(Message(kind: workFailure, status: 1))
      return
    if not owner.indexFailed:
      try:
        owner.index = finish(move(builder), stopped)
        owner.indexed = true
      except DataError:
        if lane.stopping: return
        owner.indexFailed = true
    if not lane.publish(Message(kind: workIndexReady, generation: start.generation,
        status: ord(owner.indexFailed))): return
    if owner.hasQuery:
      if not owner.handleContent(lane, owner.pendingQuery): return
      owner.pendingQuery = Message()
      owner.hasQuery = false
    while lane.take(request):
      if not owner.handleContent(lane, request): return
  except CatchableError:
    discard lane.publish(Message(kind: workFailure, status: 1))

proc stateThread*(lane: ptr Lane) {.thread.} =
  defer: lane.markDone()
  try:
    var start: Message
    if not lane.take(start) or start.kind != workStateRead: return
    let data = decodeWire(start.bytes)
    exactKeys(data, ["home", "topics"])
    if data["home"].kind != JString: invalid("invalid state admission")
    requireArray(data["topics"], 1, 256)
    var topics = initHashSet[string]()
    for entry in data["topics"]: topics.incl(requireText(entry, 1, 100))
    var store = openState(data["home"].getStr())
    let observed = store.read()
    if observed.kind notin {stateReady, stateAbsent}:
      discard lane.reply(start, ord(observed.kind))
      return
    var prefs = defaultPreferences()
    if observed.kind == stateReady: prefs = decodePreferences(observed.bytes, topics)
    let canonical = encodePreferences(prefs, topics)
    if not lane.reply(start, ord(observed.kind),
        encodeWire(%*{"raw": observed.bytes, "state": canonical})): return
    var msg: Message
    while lane.take(msg):
      if msg.kind != workStateWrite: return
      var outcome = saveRejected
      try:
        let body = decodeWire(msg.bytes)
        exactKeys(body, ["expected", "candidate"])
        if body["expected"].kind != JString or body["candidate"].kind != JString:
          invalid("invalid save request")
        let expected = body["expected"].getStr()
        let candidate = body["candidate"].getStr()
        let admitted = decodePreferences(candidate, topics)
        if encodePreferences(admitted, topics) != candidate:
          invalid("noncanonical save request")
        outcome = store.commit(expected, candidate)
      except DataError: discard
      if not lane.reply(msg, ord(outcome)): return
  except CatchableError:
    discard lane.publish(Message(kind: workFailure, status: 1))
