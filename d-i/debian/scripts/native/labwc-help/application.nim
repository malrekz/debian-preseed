## Main-context owner of all GTK state. Workers have no pointer to this
## object; every message crossing their boundary has an independent buffer.
import std/[json, os, sets, tables, strutils, monotimes]
import posix
import bounded_json
import contract, runtime_contract, content, markup, navigation, preferences, writer,
  state_store, mailbox, workers, wire, theme, search_index, gtk_api

const
  MetadataDeadlineMs = 10_000
  IndexDeadlineMs = 20_000
  ArticleDeadlineMs = 10_000
  QueryDeadlineMs = 25_000 # includes possible initial corpus construction
  FindDeadlineMs = 10_000
  StateAdmissionDeadlineMs = 5_000
  SaveAcknowledgementDeadlineMs = 5_000
  Actions = ["home", "back", "forward", "search", "find", "bookmark",
  "bookmarks", "recents", "zoom-in", "zoom-out", "preferences", "copy", "shortcuts", "about", "quit"]

type
  VisitKind = enum visitNew, visitCursor, visitRestore, visitRefresh, visitUnrecorded
  Ui = object
    app: ptr HelpApplication
    shell: ptr HelpShell
    contentLane, stateLane: ptr Lane
    contentThread, stateThread: Thread[ptr Lane]
    contentStarted, stateStarted: bool
    contentSource, stateSource, termSource, intSource: cuint
    metadataDeadline, stateDeadline, saveDeadline: cuint
    indexDeadline, articleDeadline, queryDeadline, findDeadline: cuint
    querySource, findSource, renderSource, saveSource, closeSource, drainSource: cuint
    catalog: Catalog
    positions: Table[string, int]
    categories: HashSet[string]
    theme: HelpTheme
    nav: Navigation
    prefs: Preferences
    writer: Writer
    metadataReady, indexReady, indexFailed, contentAlive, stateLoaded, writable: bool
    libraryRowsReady, stateSaveFailed, stateTransportFailed: bool
    expandedCategory: string
    closing, draining, finished, userIntent, viewValid, articleReady, transientError: bool
    failedCurrent: bool
    pendingTopic: string
    articleGeneration, queryGeneration, findGeneration, enterGeneration, resultGeneration: uint64
    pendingPage: PageRef
    pendingKind: VisitKind
    pendingCursor: int
    articlePending, queryPending: bool
    document: Document
    renderPart, renderLine: int
    query, findQuery: string
    results: seq[SearchResult]
    matches: seq[Match]
    matchCursor: int
    matchesTruncated, findActive, findPending: bool
    findStep: int
    dirtySince: int64
    retries: int
    clearAck: uint64
    exitStatus: int

proc dispatch(u: var Ui; event, value: string) {.raises: [CatchableError].}
proc requestPage(u: var Ui; page: PageRef; kind = visitNew; cursor = -1) {.raises: [CatchableError].}
proc persist(u: var Ui) {.raises: [CatchableError].}
proc finishClose(u: var Ui; failed: bool) {.raises: [].}
proc maybeQuit(u: var Ui) {.raises: [].}
proc beginClose(u: var Ui) {.raises: [CatchableError].}
proc startSave(u: var Ui) {.raises: [].}
proc scheduleSave(u: var Ui; delay: int) {.raises: [].}
proc renderSimple(u: var Ui) {.raises: [CatchableError].}
proc refreshActions(u: var Ui) {.raises: [].}
proc browse(u: var Ui) {.raises: [].}
proc handleContent(u: var Ui; msg: Message) {.raises: [CatchableError].}
proc handleState(u: var Ui; msg: Message) {.raises: [CatchableError].}
proc stateTick(ctx: pointer): cint {.cdecl, raises: [].}
proc contentTick(ctx: pointer): cint {.cdecl, raises: [].}
proc contentFailed(u: var Ui) {.raises: [].}

template owner(ctx: pointer): untyped = cast[ptr Ui](ctx)[]

proc cbool(value: bool): cint {.inline.} =
  if value: 1.cint else: 0.cint

proc cancel(source: var cuint) =
  if source != 0:
    help_remove_source(source)
    source = 0

proc toast(u: var Ui; message: string) =
  if u.shell != nil and not u.closing: help_shell_toast(u.shell, message.cstring)

proc topic(u: Ui; id: string): Topic = u.catalog.topics[u.positions[id]]

proc categoryTitle(u: Ui; id: string): string =
  for category in u.catalog.categories:
    if category.id == id: return category.title
  "Guides"

proc action(u: Ui; name: string; enabled: bool) =
  help_action_enable(u.app, name.cstring, cbool(enabled and not u.closing))

proc refreshActions(u: var Ui) {.raises: [].} =
  let usable = u.metadataReady
  let guide = u.viewValid and u.articleReady and not u.transientError and
    u.nav.current.kind == guidePage
  u.action("home", usable)
  u.action("back", usable and (u.transientError or u.nav.history.position > 0))
  u.action("forward", usable and not u.transientError and
    u.nav.history.position + 1 < u.nav.history.entries.len)
  u.action("search", usable)
  u.action("find", guide and u.contentAlive)
  u.action("copy", guide)
  u.action("bookmark", guide and u.stateLoaded)
  u.action("bookmarks", usable and u.stateLoaded)
  u.action("recents", usable and u.stateLoaded)
  for name in ["zoom-in", "zoom-out", "preferences"]:
    u.action(name, usable and u.stateLoaded)
  u.action("shortcuts", true)
  u.action("about", true)
  u.action("quit", true)
  help_shell_bookmark(u.shell, cbool(guide and u.nav.current.id in u.prefs.bookmarks))

proc clearFind(u: var Ui; restoreFocus = false) =
  u.findActive = false
  u.findPending = false
  inc u.findGeneration
  u.contentLane.supersede(workFind, u.findGeneration)
  u.findStep = 0
  u.findQuery = ""
  u.matches.setLen(0)
  u.matchCursor = -1
  cancel(u.findSource)
  cancel(u.findDeadline)
  help_shell_clear_selection(u.shell)
  help_shell_find_count(u.shell, "")
  help_shell_show_find(u.shell, 0, cbool(restoreFocus))

proc captureScroll(u: var Ui) =
  if u.viewValid and not u.transientError and help_shell_scroll_pending(u.shell) == 0:
    u.nav.remember(help_shell_scroll(u.shell))

proc savedScroll(u: Ui): float64 =
  let pos = u.nav.history.position
  if pos >= 0 and pos < u.nav.history.entries.len and
      u.nav.history.entries[pos].page == u.nav.current:
    return u.nav.history.entries[pos].scroll

proc stopPresentation(u: var Ui) =
  cancel(u.articleDeadline)
  cancel(u.renderSource)
  if u.shell != nil: help_shell_cancel_scroll(u.shell)
  u.clearFind()
  u.document = Document()
  u.articleReady = false
  u.viewValid = false

proc unavailable(u: var Ui; title, body: string; failedCurrent = false) =
  u.stopPresentation()
  u.articlePending = false
  u.transientError = true
  u.failedCurrent = failedCurrent
  help_shell_status(u.shell, title.cstring, body.cstring, 0)
  u.refreshActions()

proc rememberRecent(u: var Ui; id: string) =
  u.prefs.lastTopic = id
  # Before state admission, retain up to the largest supported history
  # preference rather than losing early visits to the temporary default.
  let limit = if u.stateLoaded: u.prefs.recentLimit else: 50
  if limit == 0: return
  var recent = @[id]
  for previous in u.prefs.recents:
    if previous != id and recent.len < limit: recent.add(previous)
  u.prefs.recents = move(recent)

proc commitPage(u: var Ui; page: PageRef; kind: VisitKind; cursor: int): bool =
  case kind
  of visitNew:
    if not u.nav.visit(page, u.savedScroll(), u.catalog.topicIds, u.categories): return false
  of visitCursor, visitRestore:
    if not u.nav.selectHistory(page, cursor): return false
  of visitRefresh:
    if page != u.nav.current: return false
  of visitUnrecorded:
    if not u.nav.visitWithoutHistory(page, u.catalog.topicIds, u.categories): return false
  if page.kind == guidePage and kind in {visitNew, visitCursor}:
    u.rememberRecent(page.id)
  u.transientError = false
  u.failedCurrent = false
  true

proc addTopicCard(u: Ui; id: string) =
  if id in u.positions:
    let item = u.topic(id)
    help_shell_card(u.shell, item.title.cstring, item.summary.cstring, item.icon.cstring, "topic", id.cstring)

proc searchRows(u: var Ui; caption: string) =
  u.libraryRowsReady = false
  help_shell_sidebar_clear(u.shell, caption.cstring)

proc browse(u: var Ui) {.raises: [].} =
  var expanded = ""
  if u.nav.current.kind == categoryPage:
    expanded = u.nav.current.id
  elif u.nav.current.kind == guidePage:
    u.positions.withValue(u.nav.current.id, idx):
      expanded = u.catalog.topics[idx[]].category
  # Catalog and theme metadata are immutable for this generation. Keep the
  # same sidebar widgets (including keyboard focus and scroll) while only
  # the selected article changes. A search result list invalidates this cache.
  if not u.libraryRowsReady or u.expandedCategory != expanded:
    help_shell_sidebar_clear(u.shell, "Library")
    help_shell_sidebar_row(u.shell, "Home", "Featured and recent guides", u.theme.icon("home").cstring, "home", "")
    help_shell_sidebar_row(u.shell, "Bookmarks", "", u.theme.icon("bookmark").cstring, "bookmarks", "")
    help_shell_sidebar_row(u.shell, "Recent Guides", "", u.theme.icon("recents").cstring, "recents", "")
    for category in u.catalog.categories:
      help_shell_sidebar_row(u.shell, category.title.cstring, "", category.icon.cstring, "category", category.id.cstring)
      if expanded == category.id:
        for item in u.catalog.topics:
          if item.category == category.id:
            help_shell_sidebar_row(u.shell, item.title.cstring, "", item.icon.cstring, "topic", item.id.cstring)
    u.expandedCategory = expanded
    u.libraryRowsReady = true
  let selected = case u.nav.current.kind
    of homePage: "home"
    of categoryPage: "category"
    of guidePage: "topic"
    of bookmarksPage: "bookmarks"
    of recentsPage: "recents"
    of unavailablePage: ""
  if selected.len != 0:
    help_shell_sidebar_select(u.shell, selected.cstring, u.nav.current.id.cstring)

proc restoreScroll(u: var Ui) =
  help_shell_restore_scroll(u.shell, u.savedScroll())

proc renderSimple(u: var Ui) {.raises: [CatchableError].} =
  case u.nav.current.kind
  of homePage:
    help_shell_page(u.shell, "Help", "Offline Library")
    help_shell_heading(u.shell, "Managed Debian Desktop Manual",
      "Complete offline documentation for desktop workflows, commands, configuration, and administration.", 1)
    if u.catalog.featured.len > 0:
      help_shell_heading(u.shell, "Featured Guides", "", 0)
      for id in u.catalog.featured: u.addTopicCard(id)
    if u.prefs.recents.len > 0:
      help_shell_heading(u.shell, "Continue Reading", "", 0)
      for i in 0..<min(3, u.prefs.recents.len): u.addTopicCard(u.prefs.recents[i])
    help_shell_heading(u.shell, "Browse by Category", "", 0)
    for category in u.catalog.categories:
      var count = 0
      for item in u.catalog.topics:
        if item.category == category.id: inc count
      help_shell_card(u.shell, category.title.cstring, ($count & " guides").cstring,
        category.icon.cstring, "category", category.id.cstring)
  of categoryPage:
    let title = u.categoryTitle(u.nav.current.id)
    help_shell_page(u.shell, title.cstring, "Category")
    help_shell_heading(u.shell, title.cstring, "Select a guide below to read full documentation and command examples.", 1)
    for item in u.catalog.topics:
      if item.category == u.nav.current.id: u.addTopicCard(item.id)
  of bookmarksPage, recentsPage:
    let bookmarks = u.nav.current.kind == bookmarksPage
    let title = if bookmarks: "Bookmarks" else: "Recent Guides"
    let items = if bookmarks: u.prefs.bookmarks else: u.prefs.recents
    help_shell_page(u.shell, title.cstring, "Your Library")
    let subtitle = if items.len == 0: "Nothing saved here yet." else: "Return to a guide you have saved or read recently."
    help_shell_heading(u.shell, title.cstring, subtitle.cstring, 1)
    for id in items: u.addTopicCard(id)
  else: return
  u.viewValid = true
  if u.query.len == 0: u.browse()
  u.restoreScroll()
  u.refreshActions()

proc escapeMarkup(value: string): string =
  for ch in value:
    case ch
    of '&': result.add("&amp;")
    of '<': result.add("&lt;")
    of '>': result.add("&gt;")
    of '"': result.add("&quot;")
    of '\'': result.add("&apos;")
    else: result.add(ch)

proc lineMarkup(line: seq[InlineRun]): string =
  for run in line:
    let text = escapeMarkup(run.text)
    case run.kind
    of inlinePlain: result.add(text)
    of inlineStrong: result.add("<b>" & text & "</b>")
    of inlineEmphasis: result.add("<i>" & text & "</i>")
    of inlineCode: result.add("<tt>" & text & "</tt>")
    of inlineTopic, inlineAddress:
      let target = if run.kind == inlineTopic: "help:" & run.target else: run.target
      result.add("<a href=\"" & escapeMarkup(target) & "\">" & text & "</a>")

proc renderTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  try:
    if u[].closing or u[].nav.current.kind != guidePage:
      u[].renderSource = 0
      return 0
    let start = getMonoTime().ticks
    var lines = 0
    while u[].renderPart < u[].document.blocks.len and lines < 12 and
        getMonoTime().ticks - start < 4_000_000:
      let part = u[].document.blocks[u[].renderPart]
      if u[].renderLine >= part.lines.len:
        inc u[].renderPart
        u[].renderLine = 0
        continue
      let line = part.lines[u[].renderLine]
      let kind = case part.kind
        of code: "code"
        of warning: "warning"
        of heading: (if part.level == 2: "heading2" else: "heading3")
        else: "paragraph"
      let marker = if part.kind == bulletList: u[].theme.listMarker else: ""
      let text = if part.kind == code: line[0].text else: lineMarkup(line)
      help_shell_line(u[].shell, text.cstring, kind.cstring, marker.cstring, cbool(part.kind != code))
      inc u[].renderLine
      inc lines
    if u[].renderPart < u[].document.blocks.len: return 1
    let item = u[].topic(u[].nav.current.id)
    if item.related.len > 0:
      help_shell_heading(u[].shell, "Related Guides", "", 0)
      for id in item.related: u[].addTopicCard(id)
    let pos = u[].positions[item.id]
    help_shell_heading(u[].shell, "Keep Exploring", "", 0)
    if pos > 0:
      let previous = u[].catalog.topics[pos-1]
      help_shell_card(u[].shell, "Previous Guide", previous.title.cstring, previous.icon.cstring, "topic", previous.id.cstring)
    if pos < u[].catalog.topics.high:
      let following = u[].catalog.topics[pos+1]
      help_shell_card(u[].shell, "Next Guide", following.title.cstring, following.icon.cstring, "topic", following.id.cstring)
    u[].document = Document()
    u[].articleReady = true
    u[].viewValid = true
    u[].renderSource = 0
    u[].restoreScroll()
    u[].refreshActions()
    u[].persist()
  except CatchableError:
    u[].renderSource = 0
    u[].unavailable("Guide unavailable", "The guide could not be displayed.", true)
  0

proc renderArticle(u: var Ui; doc: sink Document) =
  let item = u.topic(u.nav.current.id)
  let category = u.categoryTitle(item.category)
  help_shell_page(u.shell, item.title.cstring, category.cstring)
  help_shell_heading(u.shell, item.title.cstring, item.summary.cstring, 1)
  help_shell_heading(u.shell, category.cstring, ("Updated " & item.updated).cstring, 0)
  u.document = move(doc)
  u.renderPart = 0
  u.renderLine = 0
  u.renderSource = help_idle(renderTick, addr u)
  if u.renderSource == 0:
    u.unavailable("Guide unavailable", "The reader could not schedule presentation.", true)
    return
  if u.query.len == 0: u.browse()
  u.refreshActions()

proc contentExpired(u: var Ui; kind: WorkKind) =
  # The expired source is owned by this callback, not by the fd watch.
  # Drain already queued messages before declaring a stall. A reply can
  # trigger new navigation and attach a replacement observer in this turn.
  case kind
  of workIndexReady: u.indexDeadline = 0
  of workArticle: u.articleDeadline = 0
  of workQuery: u.queryDeadline = 0
  of workFind: u.findDeadline = 0
  else: return
  if u.closing or not u.contentAlive: return
  try:
    var msg: Message
    while u.contentLane.receive(msg): u.handleContent(msg)
    if u.closing or not u.contentAlive: return
    let expired = case kind
      of workIndexReady: u.indexDeadline == 0 and not u.indexReady and not u.indexFailed
      of workArticle: u.articleDeadline == 0 and u.articlePending
      of workQuery: u.queryDeadline == 0 and u.queryPending
      of workFind: u.findDeadline == 0 and u.findSource == 0 and u.findPending
      else: false
    if expired: u.contentFailed()
  except CatchableError:
    if not u.closing and u.contentAlive: u.contentFailed()

proc indexDeadlineTick(ctx: pointer): cint {.cdecl, raises: [].} =
  owner(ctx).contentExpired(workIndexReady)
  0

proc articleDeadlineTick(ctx: pointer): cint {.cdecl, raises: [].} =
  owner(ctx).contentExpired(workArticle)
  0

proc queryDeadlineTick(ctx: pointer): cint {.cdecl, raises: [].} =
  owner(ctx).contentExpired(workQuery)
  0

proc findDeadlineTick(ctx: pointer): cint {.cdecl, raises: [].} =
  owner(ctx).contentExpired(workFind)
  0

proc requestPage(u: var Ui; page: PageRef; kind = visitNew; cursor = -1) {.raises: [CatchableError].} =
  if u.closing: return
  if not u.metadataReady:
    if page.kind == guidePage and validTopic(page.id): u.pendingTopic = page.id
    return
  if not admitted(page, u.catalog.topicIds, u.categories):
    u.captureScroll()
    inc u.articleGeneration
    u.contentLane.supersede(workArticle, u.articleGeneration)
    u.unavailable("Guide not found", "Choose another guide from the library or return Home.")
    return
  if kind == visitNew and u.viewValid and not u.transientError and page == u.nav.current and
      u.nav.hasCurrentHistory:
    return
  u.captureScroll()
  u.stopPresentation()
  inc u.articleGeneration
  u.contentLane.supersede(workArticle, u.articleGeneration)
  u.articlePending = false
  if page.kind == guidePage:
    if not u.contentAlive:
      u.unavailable("Library unavailable", "Close Help and restore the managed documentation assets.",
        page == u.nav.current)
      return
    u.pendingPage = page
    u.pendingKind = kind
    u.pendingCursor = cursor
    u.articlePending = true
    help_shell_status(u.shell, "Opening guide…", "Reading the verified local article.", 1)
    u.articleDeadline = help_timeout(ArticleDeadlineMs, articleDeadlineTick, addr u)
    if u.articleDeadline == 0 or
        not u.contentLane.submit(Message(kind: workArticle, generation: u.articleGeneration, bytes: page.id)):
      u.contentFailed()
      return
  else:
    if not u.commitPage(page, kind, cursor): return
    u.renderSimple()
    u.persist()
  u.refreshActions()

proc historyMove(u: var Ui; delta: int) =
  if u.transientError:
    if delta < 0:
      # An invalid deep link can return to the last logical page, but a
      # failed restoration of that very page must not retry forever.
      if u.failedCurrent: u.requestPage(PageRef(kind: homePage))
      else: u.requestPage(u.nav.current, visitRefresh)
    return
  let dest = u.nav.history.position + delta
  if dest >= 0 and dest < u.nav.history.entries.len:
    u.requestPage(u.nav.history.entries[dest].page, visitCursor, dest)

proc submitQuery(u: var Ui) =
  if u.closing or not u.metadataReady or u.query.len == 0 or u.query.len > 4096: return
  if not u.contentAlive or u.indexFailed:
    u.enterGeneration = 0
    u.searchRows("Search unavailable")
    return
  # Repeated Enter requests express selection intent, not another worker
  # request or permission to extend the original generation's deadline.
  if u.queryPending or u.resultGeneration == u.queryGeneration: return
  u.queryDeadline = help_timeout(QueryDeadlineMs, queryDeadlineTick, addr u)
  if u.queryDeadline == 0 or
      not u.contentLane.submit(Message(kind: workQuery, generation: u.queryGeneration, bytes: u.query)):
    u.contentFailed()
    return
  u.queryPending = true

proc queryTick(ctx: pointer): cint {.cdecl, raises: [].} =
  try:
    owner(ctx).querySource = 0
    owner(ctx).submitQuery()
  except CatchableError:
    if not owner(ctx).closing and owner(ctx).contentAlive: owner(ctx).contentFailed()
  0

proc updateQuery(u: var Ui; value: string) =
  if value == u.query: return
  cancel(u.querySource)
  cancel(u.queryDeadline)
  u.queryPending = false
  inc u.queryGeneration
  u.contentLane.supersede(workQuery, u.queryGeneration)
  u.enterGeneration = 0
  u.resultGeneration = 0
  u.results.setLen(0)
  u.query = value
  if value.len > 4096:
    u.searchRows("Search text is too long")
    return
  if strutils.strip(value).len == 0:
    u.query = ""
    if u.metadataReady: u.browse()
    return
  if not u.contentAlive or u.indexFailed:
    u.searchRows("Search unavailable")
    return
  u.searchRows(if u.indexReady: "Searching…" else: "Preparing search…")
  if u.metadataReady:
    u.querySource = help_timeout(150, queryTick, addr u)
    if u.querySource == 0: u.submitQuery()

proc selectResult(u: var Ui; id: string) =
  if u.resultGeneration == u.queryGeneration and u.query.len != 0:
    for item in u.results:
      if item.id == id:
        u.userIntent = true
        u.requestPage(PageRef(kind: guidePage, id: id))
        return

proc nextMatch(u: var Ui; delta: int) =
  if not u.findActive or not u.articleReady: return
  if u.findPending:
    u.findStep = delta
    return
  if u.matches.len == 0: return
  if u.matchCursor < 0:
    u.matchCursor = if delta < 0: u.matches.high else: 0
  else:
    u.matchCursor = (u.matchCursor + delta + u.matches.len) mod u.matches.len
  let hit = u.matches[u.matchCursor]
  help_shell_select(u.shell, cint(hit.line), cint(hit.first), cint(hit.last))
  let countLabel = $(u.matchCursor + 1) & " / " & $u.matches.len &
    (if u.matchesTruncated: "+" else: "")
  help_shell_find_count(u.shell, countLabel.cstring)

proc submitFind(u: var Ui) =
  if u.closing or not u.findActive or not u.articleReady or not u.findPending: return
  if not u.contentAlive:
    u.findPending = false
    help_shell_find_count(u.shell, "Unavailable")
    return
  if u.findDeadline != 0: return
  let body = encodeWire(%*{"id": u.nav.current.id, "query": u.findQuery})
  u.findDeadline = help_timeout(FindDeadlineMs, findDeadlineTick, addr u)
  if u.findDeadline == 0 or
      not u.contentLane.submit(Message(kind: workFind, generation: u.findGeneration, bytes: body)):
    u.contentFailed()

proc findTick(ctx: pointer): cint {.cdecl, raises: [].} =
  try:
    owner(ctx).findSource = 0
    owner(ctx).submitFind()
  except CatchableError:
    if not owner(ctx).closing and owner(ctx).contentAlive: owner(ctx).contentFailed()
  0

proc updateFind(u: var Ui; value: string) =
  if not u.findActive or not u.articleReady: return
  cancel(u.findSource)
  cancel(u.findDeadline)
  inc u.findGeneration
  u.contentLane.supersede(workFind, u.findGeneration)
  u.findQuery = value
  u.findStep = 1
  u.matches.setLen(0)
  u.matchCursor = -1
  u.findPending = false
  help_shell_clear_selection(u.shell)
  if value.len == 0:
    help_shell_find_count(u.shell, "")
  elif value.len > 4096:
    help_shell_find_count(u.shell, "Too long")
  elif not u.contentAlive:
    help_shell_find_count(u.shell, "Unavailable")
  else:
    u.findPending = true
    help_shell_find_count(u.shell, "Finding…")
    u.findSource = help_timeout(100, findTick, addr u)
    if u.findSource == 0: u.submitFind()

proc readOnly(u: var Ui; message: string) =
  let notify = u.writable or not u.stateLoaded
  # Read-only at initial admission is an intentional temporary session.
  # Losing an already admitted writer is a persistence failure, even if an
  # encode/submit error happened before it acquired a new generation.
  if u.writable: u.stateSaveFailed = true
  u.stateLoaded = true
  u.writable = false
  if u.prefs.recents.len > u.prefs.recentLimit:
    u.prefs.recents.setLen(u.prefs.recentLimit)
  cancel(u.saveSource)
  cancel(u.stateDeadline)
  # Do not cancel a queued or executing transaction merely because a later
  # intent could not be encoded. Observe its outcome before retiring the lane.
  if not u.writer.writing:
    cancel(u.saveDeadline)
    if u.stateLane != nil: u.stateLane.stop()
  if notify: u.toast(message)
  u.refreshActions()

proc stateFailure(u: var Ui) =
  # Retire the transport before inspecting or mutating another outcome.
  # A reply racing a timeout cannot re-enable saving or acknowledge a
  # generation whose durability was already classified as uncertain.
  if u.stateTransportFailed: return
  u.stateTransportFailed = true
  cancel(u.saveDeadline)
  let uncertain = u.writer.writing
  if uncertain: u.writer.failTransport()
  if u.stateLane != nil: u.stateLane.stop()
  u.readOnly(if uncertain: "Preference durability is uncertain; no automatic retry will be attempted."
    else: "Private preferences are unavailable; using temporary settings.")
  if u.closing: u.finishClose(u.stateSaveFailed or uncertain or
    u.writer.desiredGeneration != u.writer.acknowledged)

proc acknowledge(u: var Ui) =
  if u.clearAck != 0 and u.writer.acknowledged >= u.clearAck:
    u.clearAck = 0
    u.toast("Reading history cleared.")

proc saveTick(ctx: pointer): cint {.cdecl, raises: [].} =
  try:
    owner(ctx).saveSource = 0
    owner(ctx).startSave()
  except CatchableError:
    owner(ctx).readOnly("Reading preferences could not be saved.")
    if owner(ctx).closing: owner(ctx).finishClose(true)
  0

proc scheduleSave(u: var Ui; delay: int) {.raises: [].} =
  cancel(u.saveSource)
  if u.writable and not u.writer.settled:
    u.saveSource = help_timeout(cuint(max(1, delay)), saveTick, addr u)
    if u.saveSource == 0:
      # No source means no retry/debounce owner. Do not silently leave a
      # dirty generation waiting until exit, or recursively spin on retries.
      u.readOnly("Reading preferences could not be scheduled for saving.")
      if u.closing: u.finishClose(true)

proc persist(u: var Ui) {.raises: [CatchableError].} =
  if not u.writable or u.closing: return
  u.prefs.history = u.nav.history
  try:
    if not u.writer.submit(encodePreferences(u.prefs, u.catalog.topicIds)):
      u.readOnly("Reading preferences could not be saved.")
      return
    u.acknowledge()
    if u.writer.settled:
      u.dirtySince = 0
      cancel(u.saveSource)
    elif not u.writer.writing:
      let now = getMonoTime().ticks
      if u.dirtySince == 0: u.dirtySince = now
      let remaining = max(1'i64, 2000 - (now-u.dirtySince) div 1_000_000)
      u.scheduleSave(int(min(300'i64, remaining)))
  except DataError:
    u.readOnly("Reading preferences could not be saved.")

proc saveAcknowledgementTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  u[].saveDeadline = 0
  if u[].draining or not u[].writer.writing: return 0
  try:
    # Observe any already queued durable outcome before expiring this
    # transaction. During close, a successful outcome can submit the next
    # generation and arm its own deadline; do not expire that new write.
    var msg: Message
    while u[].stateLane.receive(msg):
      if not u[].draining: u[].handleState(msg)
    if not u[].draining and u[].saveDeadline == 0 and u[].writer.writing:
      u[].stateFailure()
  except CatchableError:
    u[].stateFailure()
  0

proc startSave(u: var Ui) {.raises: [].} =
  if not u.writable: return
  var job: Snapshot
  var expected: string
  if not u.writer.beginSave(job, expected):
    if u.closing and u.writer.settled: u.finishClose(u.writer.blocked)
    return
  u.dirtySince = 0
  var submitted = false
  try:
    let payload = encodeWire(%*{"expected": expected, "candidate": job.bytes})
    # Attach the one-shot observer before queueing work. Both this function
    # and its timeout run on the same GTK context, so no callback can race
    # this submission. Failure to attach means no disk transaction starts.
    u.saveDeadline = help_timeout(SaveAcknowledgementDeadlineMs, saveAcknowledgementTick, addr u)
    if u.saveDeadline != 0:
      submitted = u.stateLane.submit(Message(kind: workStateWrite, generation: job.generation, bytes: payload))
  except CatchableError:
    # The transport was never entered if encoding failed. A false submit
    # similarly guarantees the request was not queued.
    discard
  if not submitted:
    cancel(u.saveDeadline)
    discard u.writer.complete(job.generation, saveRejected)
    u.readOnly("Reading preferences could not be saved.")
    if u.closing: u.finishClose(true)

proc closeTick(ctx: pointer): cint {.cdecl, raises: [].} =
  owner(ctx).closeSource = 0
  owner(ctx).finishClose(true)
  0

proc workersDone(u: var Ui): bool =
  (not u.contentStarted or u.contentLane.done) and
    (not u.stateStarted or u.stateLane.done)

proc maybeQuit(u: var Ui) {.raises: [].} =
  if not u.draining or u.finished or not u.workersDone(): return
  u.finished = true
  cancel(u.drainSource)
  help_application_quit(u.app)

proc drainTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  u[].drainSource = 0
  if not u[].finished:
    if u[].workersDone():
      u[].maybeQuit()
    else:
      u[].exitStatus = 1
      u[].finished = true
      try: stderr.writeLine("labwc-help: worker shutdown deadline exceeded")
      except IOError: discard
      help_application_quit(u[].app)
  0

proc finishClose(u: var Ui; failed: bool) {.raises: [].} =
  if u.finished: return
  if failed and u.exitStatus == 0:
    u.exitStatus = 1
    try: stderr.writeLine("labwc-help: final reading state not confirmed durable")
    except IOError: discard
  if u.draining:
    u.maybeQuit()
    return
  u.closing = true
  u.draining = true
  cancel(u.closeSource)
  cancel(u.metadataDeadline)
  cancel(u.indexDeadline)
  cancel(u.articleDeadline)
  cancel(u.queryDeadline)
  cancel(u.findDeadline)
  cancel(u.stateDeadline)
  cancel(u.saveDeadline)
  cancel(u.saveSource)
  cancel(u.querySource)
  cancel(u.findSource)
  cancel(u.renderSource)
  if u.shell != nil: help_shell_cancel_scroll(u.shell)
  if u.contentLane != nil: u.contentLane.stop()
  if u.stateLane != nil: u.stateLane.stop()
  # Keep the main context and its eventfd watches alive until both
  # owners acknowledge termination. Normal close never takes the _exit
  # path just because a worker has not been scheduled yet.
  u.maybeQuit()
  if not u.finished:
    if u.shell != nil:
      help_shell_status(u.shell, "Closing Help…", "Releasing local workers.", 1)
    u.drainSource = help_timeout(1000, drainTick, addr u)
    if u.drainSource == 0:
      u.exitStatus = 1
      u.finished = true
      help_application_quit(u.app)

proc beginClose(u: var Ui) {.raises: [CatchableError].} =
  if u.closing: return
  u.captureScroll()
  if u.writable:
    var width, height, maximized: cint
    help_shell_geometry(u.shell, addr width, addr height, addr maximized)
    u.prefs.maximized = maximized != 0
    if not u.prefs.maximized and width >= 320 and height >= 360:
      u.prefs.width = clamp(int(width), 320, 3840)
      u.prefs.height = clamp(int(height), 360, 2160)
    u.persist()
  u.closing = true
  u.stopPresentation()
  cancel(u.indexDeadline)
  cancel(u.queryDeadline)
  cancel(u.querySource)
  cancel(u.saveSource)
  u.refreshActions()
  if u.contentLane != nil: u.contentLane.stop()
  if not u.writer.writing and (not u.writable or u.writer.settled):
    u.finishClose(u.stateSaveFailed or u.writer.desiredGeneration != u.writer.acknowledged)
    return
  u.writer.close()
  help_shell_status(u.shell, "Closing Help…", "Finishing the latest reading preferences.", 1)
  u.closeSource = help_timeout(2000, closeTick, addr u)
  if u.closeSource == 0: u.finishClose(true)
  elif u.writable: u.startSave()
  # A disabled writer may still have one submitted transaction to drain.

proc stateAdmissionTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  u[].stateDeadline = 0
  if not u[].closing and not u[].stateLoaded:
    try:
      # Consume any already-published result before classifying a timeout.
      # Do not invoke the fd callback here: its source identity belongs to
      # GLib, which must retire that watch itself.
      var msg: Message
      while u[].stateLane.receive(msg): u[].handleState(msg)
      if not u[].stateLoaded:
        u[].readOnly("Private preferences did not become available; using temporary settings.")
    except CatchableError:
      u[].stateFailure()
  0

proc beginState(u: var Ui) =
  u.stateLane = newLane()
  if u.stateLane == nil:
    u.readOnly("Private preferences are unavailable; using temporary settings.")
    return
  u.stateSource = help_watch_fd(u.stateLane.fd, stateTick, addr u)
  if u.stateSource == 0:
    u.stateLane.stop()
    u.readOnly("Private preferences are unavailable; using temporary settings.")
    return
  var ids: seq[string]
  for item in u.catalog.topics: ids.add(item.id)
  let payload = encodeWire(%*{"home": getEnv("HOME"), "topics": ids})
  if not u.stateLane.submit(Message(kind: workStateRead, generation: 1, bytes: payload)):
    cancel(u.stateSource)
    u.stateLane.stop()
    u.readOnly("Private preferences are unavailable; using temporary settings.")
    return
  u.stateDeadline = help_timeout(StateAdmissionDeadlineMs, stateAdmissionTick, addr u)
  if u.stateDeadline == 0:
    cancel(u.stateSource)
    u.stateLane.stop()
    u.readOnly("Private preferences could not be scheduled; using temporary settings.")
    return
  try:
    createThread(u.stateThread, stateThread, u.stateLane)
    u.stateStarted = true
  except CatchableError:
    cancel(u.stateSource)
    u.stateLane.stop()
    u.readOnly("Private preferences are unavailable; using temporary settings.")

proc handleState(u: var Ui; msg: Message) {.raises: [CatchableError].} =
  if u.stateTransportFailed: return
  case msg.kind
  of workStateRead:
    if u.closing: return
    # A timed-out admission is terminal even if its owner won the race
    # to publish immediately before the lane was stopped.
    if u.stateLoaded and not u.writable: return
    if u.stateLoaded or msg.generation != 1: invalid("unexpected state admission")
    cancel(u.stateDeadline)
    if msg.status notin [ord(stateReady), ord(stateAbsent)]:
      u.readOnly("Private preferences are unavailable; using temporary settings.")
      return
    let payload = decodeWire(msg.bytes)
    exactKeys(payload, ["raw", "state"])
    if payload["raw"].kind != JString or payload["state"].kind != JString:
      invalid("invalid state projection")
    let prior = u.nav.history
    let earlyPrefs = u.prefs
    u.prefs = decodePreferences(payload["state"].getStr(), u.catalog.topicIds)
    u.writer = newWriter(payload["raw"].getStr())
    u.stateLoaded = true
    u.writable = true
    help_shell_scheme(u.shell, u.prefs.appearance.cstring)
    help_shell_zoom(u.shell, cint(u.prefs.textSize))
    help_shell_restore_geometry(u.shell, cint(u.prefs.width), cint(u.prefs.height), cbool(u.prefs.maximized))
    if u.userIntent:
      # A deep link may arrive before the first session visit has been
      # committed. Keep the saved cursor as the recovery destination while
      # the status page is visible; never attach Home's scroll to it.
      let merged = mergeStartupHistory(u.prefs.history, prior)
      if prior.entries.len == 0 and not u.viewValid:
        u.nav.adoptStoredHistory(merged.history)
      else:
        u.nav.history = merged.history
        if not u.nav.hasCurrentHistory:
          discard u.nav.visit(u.nav.current, 0, u.catalog.topicIds, u.categories)
      u.prefs.mergeStartupRecents(earlyPrefs, u.catalog.topicIds)
      if u.articlePending and u.pendingKind in {visitCursor, visitRestore}:
        # The pending read refers to a pre-merge session history index.
        if u.pendingCursor >= 0 and u.pendingCursor < merged.sessionIndices.len:
          u.pendingCursor = merged.sessionIndices[u.pendingCursor]
        else:
          u.unavailable("Guide unavailable", "The requested reading position is no longer available.")
      if u.viewValid and not u.transientError and u.nav.current.kind != guidePage:
        u.renderSimple()
      u.persist()
    else:
      if u.prefs.history.position >= 0:
        # The currently rendered Home is only a startup placeholder.
        # Prevent its geometry/scroll from overwriting the saved guide.
        u.viewValid = false
        u.nav.adoptStoredHistory(u.prefs.history)
        u.requestPage(u.nav.current, visitRestore, u.nav.history.position)
      elif u.prefs.lastTopic in u.catalog.topicIds:
        u.nav.history = u.prefs.history
        u.requestPage(PageRef(kind: guidePage, id: u.prefs.lastTopic))
      else:
        u.nav.history = u.prefs.history
        discard u.nav.visit(PageRef(kind: homePage), 0, u.catalog.topicIds, u.categories)
        u.renderSimple()
    u.refreshActions()
  of workStateWrite:
    if msg.status < 0 or msg.status > ord(high(SaveOutcome)): invalid("invalid save outcome")
    let outcome = SaveOutcome(msg.status)
    if not u.writer.complete(msg.generation, outcome):
      invalid("unexpected durable state acknowledgement")
    cancel(u.saveDeadline)
    u.acknowledge()
    if not u.writable:
      # An earlier local failure made the session read-only. This outcome
      # settles the old transaction but must never re-enable the writer.
      u.stateLane.stop()
      if u.closing: u.finishClose(true)
      return
    if outcome in {saveCommitted, saveUnchanged}:
      u.retries = 0
      if u.writer.settled:
        if u.closing: u.finishClose(false)
      elif u.closing: u.startSave()
      else: u.scheduleSave(300)
    elif outcome in {saveBusy, savePrecommitFailure}:
      if u.writer.settled:
        u.retries = 0
        if u.closing: u.finishClose(false)
      elif u.retries < 3:
        inc u.retries
        u.scheduleSave(100 * (1 shl (u.retries-1)))
      else:
        u.readOnly("Preferences could not be saved safely; using temporary settings.")
        if u.closing: u.finishClose(true)
    else:
      u.readOnly(if outcome == saveUnknown: "Preference durability is uncertain; no automatic retry will be attempted."
        else: "Preferences could not be saved safely; using temporary settings.")
      if u.closing: u.finishClose(true)
  of workFailure: u.stateFailure()
  else: invalid("unexpected state lane message")

proc stateTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  try:
    u[].stateLane.ack()
    var msg: Message
    while u[].stateLane.receive(msg):
      if not u[].draining: u[].handleState(msg)
    if u[].stateLane.drained:
      u[].stateSource = 0
      if u[].draining:
        u[].maybeQuit()
      else:
        u[].stateFailure()
      return 0
  except CatchableError:
    u[].stateFailure()
  1

proc contentFailed(u: var Ui) {.raises: [].} =
  # Fatal projection/worker failure is terminal for this generation. Stop
  # work and never apply any further queued content messages to GTK.
  cancel(u.metadataDeadline)
  cancel(u.indexDeadline)
  cancel(u.articleDeadline)
  cancel(u.queryDeadline)
  cancel(u.findDeadline)
  if u.contentLane != nil: u.contentLane.stop()
  u.contentAlive = false
  u.indexReady = false
  u.indexFailed = true
  cancel(u.querySource)
  cancel(u.findSource)
  u.queryPending = false
  u.resultGeneration = 0
  u.enterGeneration = 0
  u.results.setLen(0)
  u.findPending = false
  u.matches.setLen(0)
  u.matchCursor = -1
  help_shell_clear_selection(u.shell)
  if u.findActive: help_shell_find_count(u.shell, "Unavailable")
  if not u.metadataReady or u.articlePending or (not u.viewValid and u.renderSource == 0):
    u.unavailable("Library unavailable", "Restore the managed Help documentation and reopen Help.",
      u.articlePending and u.pendingPage == u.nav.current)
  else:
    if u.query.len == 0: u.browse()
    else: u.searchRows("Search unavailable")
    u.toast("The content worker is unavailable.")
  u.refreshActions()

proc handleContent(u: var Ui; msg: Message) {.raises: [CatchableError].} =
  if u.closing or not u.contentAlive: return
  case msg.kind
  of workInitialize:
    if u.metadataReady or msg.generation != 1 or msg.status != 0:
      invalid("unexpected content admission")
    cancel(u.metadataDeadline)
    let data = decodeWire(msg.bytes)
    exactKeys(data, ["catalog", "theme"])
    if data["catalog"].kind != JString or data["theme"].kind != JString: invalid("invalid metadata projection")
    u.catalog = parseCatalog(data["catalog"].getStr())
    u.theme = decodeTheme(data["theme"].getStr())
    for i, item in u.catalog.topics: u.positions[item.id] = i
    for category in u.catalog.categories: u.categories.incl(category.id)
    for role, name in u.theme.icons: help_shell_icon(u.shell, role.cstring, name.cstring)
    help_shell_icons_commit(u.shell)
    u.metadataReady = true
    u.renderSimple()
    u.beginState()
    u.indexDeadline = help_timeout(IndexDeadlineMs, indexDeadlineTick, addr u)
    if u.indexDeadline == 0:
      u.contentFailed()
      return
    if u.pendingTopic.len != 0:
      let id = u.pendingTopic
      u.pendingTopic = ""
      u.requestPage(PageRef(kind: guidePage, id: id))
    if u.query.len > 0: u.submitQuery()
  of workArticle:
    if not u.articlePending or msg.generation != u.articleGeneration: return
    cancel(u.articleDeadline)
    if msg.status != ord(guideReady):
      u.unavailable("Guide unavailable", "This guide is missing, invalid or unsupported. Choose another guide.",
        u.pendingPage == u.nav.current)
      return
    var doc = unpackDocument(msg.bytes, u.catalog.topicIds)
    u.articlePending = false
    if not u.commitPage(u.pendingPage, u.pendingKind, u.pendingCursor):
      u.unavailable("Guide unavailable", "The requested reading position is no longer available.")
      return
    u.renderArticle(move(doc))
  of workIndexReady:
    if not u.metadataReady or msg.generation != 1 or u.indexReady or u.indexFailed:
      invalid("unexpected index admission")
    cancel(u.indexDeadline)
    u.indexReady = msg.status == 0
    u.indexFailed = not u.indexReady
    if u.indexFailed:
      cancel(u.querySource)
      cancel(u.queryDeadline)
      u.queryPending = false
      u.enterGeneration = 0
      if u.query.len > 0: u.searchRows("Search unavailable")
  of workQuery:
    if not u.queryPending or msg.generation != u.queryGeneration or u.query.len == 0: return
    cancel(u.queryDeadline)
    u.queryPending = false
    if msg.status != 0:
      u.enterGeneration = 0
      u.searchRows("Search unavailable")
      return
    u.results = unpackResults(msg.bytes, u.catalog.topicIds)
    u.resultGeneration = msg.generation
    let caption = if u.results.len == 0: "No matching guides" else: $u.results.len & " matching guides"
    u.searchRows(caption)
    for item in u.results:
      help_shell_sidebar_row(u.shell, item.title.cstring, item.snippet.cstring,
        u.topic(item.id).icon.cstring, "search-result", item.id.cstring)
    if u.enterGeneration == msg.generation:
      u.enterGeneration = 0
      if u.results.len > 0: u.selectResult(u.results[0].id)
  of workFind:
    if not u.findPending or not u.findActive or msg.generation != u.findGeneration or not u.articleReady: return
    cancel(u.findDeadline)
    u.findPending = false
    if msg.status != 0:
      help_shell_find_count(u.shell, "Unavailable")
      return
    let result = unpackMatches(msg.bytes)
    if not result.exact:
      help_shell_find_count(u.shell, "Range unavailable")
      return
    u.matches = result.matches
    u.matchesTruncated = result.truncated
    u.matchCursor = -1
    if u.matches.len == 0: help_shell_find_count(u.shell, "No matches")
    else: u.nextMatch(if u.findStep == -1: -1 else: 1)
    u.findStep = 0
  of workFailure: u.contentFailed()
  else: discard

proc contentTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  try:
    u[].contentLane.ack()
    var msg: Message
    while u[].contentLane.receive(msg): u[].handleContent(msg)
    if u[].contentLane.drained:
      u[].contentSource = 0
      if u[].draining: u[].maybeQuit()
      elif u[].contentAlive and not u[].closing: u[].contentFailed()
      return 0
  except CatchableError:
    if not u[].closing: u[].contentFailed()
  1

proc metadataAdmissionTick(ctx: pointer): cint {.cdecl, raises: [].} =
  var u = addr owner(ctx)
  u[].metadataDeadline = 0
  if not u[].closing and not u[].metadataReady:
    try:
      var msg: Message
      while u[].contentLane.receive(msg): u[].handleContent(msg)
      if not u[].metadataReady and u[].contentAlive:
        u[].contentFailed()
        help_shell_status(u[].shell, "Library unavailable",
          "The local documentation did not become available. Close Help and verify the managed assets.", 0)
    except CatchableError:
      u[].contentFailed()
  0

proc terminationTick(ctx: pointer): cint {.cdecl, raises: [].} =
  try: owner(ctx).beginClose()
  except CatchableError: owner(ctx).finishClose(true)
  1

proc addActions(u: var Ui) =
  for name in Actions:
    let accelerators = case name
      of "home": ("<Alt>Home", "")
      of "back": ("<Alt>Left", "")
      of "forward": ("<Alt>Right", "")
      of "search": ("<Primary>k", "<Primary>l")
      of "find": ("<Primary>f", "")
      of "bookmark": ("<Primary>d", "")
      of "zoom-in": ("<Primary>plus", "<Primary>equal")
      of "zoom-out": ("<Primary>minus", "")
      of "shortcuts": ("F1", "")
      of "quit": ("<Primary>q", "<Primary>w")
      else: ("", "")
    help_action_add(u.app, name.cstring, accelerators[0].cstring, accelerators[1].cstring)

proc ensureShell(u: var Ui) =
  if u.shell != nil: return
  if help_application_remote(u.app) != 0:
    # A secondary forwards its request through GApplication and exits;
    # even an unexpected local callback must not create another owner.
    u.exitStatus = 1
    u.finishClose(false)
    return
  u.addActions()
  u.shell = help_shell_new(u.app)
  u.refreshActions()
  u.termSource = help_signal(SIGTERM, terminationTick, addr u)
  u.intSource = help_signal(SIGINT, terminationTick, addr u)
  if u.termSource == 0 or u.intSource == 0:
    # Never begin worker/state ownership without the managed shutdown
    # signal handlers. No GTK loop is allowed to outlive failed admission.
    u.exitStatus = 1
    u.finishClose(true)
    return
  u.contentLane = newLane()
  if u.contentLane == nil:
    u.contentFailed()
    return
  if not u.contentLane.submit(Message(kind: workInitialize, generation: 1, bytes: HelpDataRoot)):
    u.contentFailed()
    return
  u.contentAlive = true
  u.contentSource = help_watch_fd(u.contentLane.fd, contentTick, addr u)
  if u.contentSource == 0:
    u.contentLane.stop()
    u.contentFailed()
    return
  u.metadataDeadline = help_timeout(MetadataDeadlineMs, metadataAdmissionTick, addr u)
  if u.metadataDeadline == 0:
    cancel(u.contentSource)
    u.contentLane.stop()
    u.contentFailed()
    return
  try:
    createThread(u.contentThread, contentThread, u.contentLane)
    u.contentStarted = true
  except CatchableError:
    cancel(u.contentSource)
    u.contentLane.stop()
    u.contentFailed()

proc zoom(u: var Ui; value: int) =
  u.prefs.textSize = clamp(value, 80, 180)
  help_shell_zoom(u.shell, cint(u.prefs.textSize))
  u.persist()

proc dispatch(u: var Ui; event, value: string) {.raises: [CatchableError].} =
  if u.closing: return
  if event == "activate":
    u.ensureShell()
    if not u.closing:
      help_shell_present(u.shell)
      if help_application_ready(u.app) == 0:
        u.exitStatus = 1
        u.finishClose(false)
    return
  if u.shell == nil: return
  case event
  of "quit": u.beginClose()
  of "about":
    help_shell_alert(u.shell, ("Help " & HelpVersion).cstring,
      "Native offline documentation for the managed Debian desktop. Help never executes displayed commands or opens websites.", "", "", "")
  of "shortcuts":
    help_shell_alert(u.shell, "Keyboard Shortcuts",
      "Ctrl+K / Ctrl+L  Search guides\nAlt+Left / Right  Reading history\nAlt+Home  Home\nCtrl+F  Find in guide\nCtrl+D  Bookmark\nCtrl++ / Ctrl+-  Text size\nCtrl+C  Copy selection\nF1  Shortcuts\nCtrl+Q / Ctrl+W  Close", "", "", "")
  of "home", "category", "topic", "bookmarks", "recents":
    if event in ["bookmarks", "recents"] and not u.stateLoaded: return
    u.userIntent = true
    let page = case event
      of "home": PageRef(kind: homePage)
      of "category": PageRef(kind: categoryPage, id: value)
      of "topic": PageRef(kind: guidePage, id: value)
      of "bookmarks": PageRef(kind: bookmarksPage)
      else: PageRef(kind: recentsPage)
    u.requestPage(page)
  of "back", "forward":
    u.userIntent = true
    u.historyMove(if event == "back": -1 else: 1)
  of "search": help_shell_focus_search(u.shell)
  of "query": u.updateQuery(value)
  of "query-enter":
    u.updateQuery(value)
    if u.query.len == 0 or u.query.len > 4096: return
    if u.resultGeneration == u.queryGeneration:
      if u.results.len > 0: u.selectResult(u.results[0].id)
    else:
      u.enterGeneration = u.queryGeneration
      cancel(u.querySource)
      u.submitQuery()
  of "search-result": u.selectResult(value)
  of "find":
    if u.articleReady:
      u.findActive = true
      help_shell_show_find(u.shell, 1, 0)
  of "find-query": u.updateFind(value)
  of "find-next", "find-prev":
    if u.findPending and u.findSource != 0:
      cancel(u.findSource)
      u.submitFind()
    u.nextMatch(if event == "find-prev": -1 else: 1)
  of "find-close": u.clearFind(true)
  of "bookmark":
    if not u.articleReady or not u.stateLoaded: return
    let id = u.nav.current.id
    let pos = u.prefs.bookmarks.find(id)
    if pos >= 0:
      u.prefs.bookmarks.delete(pos)
      u.toast("Bookmark removed from this session.")
    elif u.prefs.bookmarks.len < 256:
      u.prefs.bookmarks.add(id)
      u.toast("Bookmark added to this session.")
    u.refreshActions()
    u.persist()
  of "zoom-in", "zoom-out":
    if u.stateLoaded: u.zoom(u.prefs.textSize + (if event == "zoom-in": 10 else: -10))
  of "text-size":
    if u.stateLoaded: u.zoom(parseInt(value))
  of "recent-limit":
    if u.stateLoaded:
      u.prefs.recentLimit = clamp(parseInt(value), 0, 50)
      if u.prefs.recents.len > u.prefs.recentLimit: u.prefs.recents.setLen(u.prefs.recentLimit)
      u.persist()
  of "appearance":
    if u.stateLoaded and value in ["system", "light", "dark"]:
      u.prefs.appearance = value
      help_shell_scheme(u.shell, value.cstring)
      u.persist()
  of "preferences":
    if u.stateLoaded:
      help_shell_preferences(u.shell, cint(u.prefs.textSize), cint(u.prefs.recentLimit), u.prefs.appearance.cstring)
  of "clear-request":
    help_shell_alert(u.shell, "Clear reading history?", "Bookmarks and reading preferences will be kept.",
      "Clear history", "clear-confirm", "")
  of "clear-confirm":
    if not u.stateLoaded: return
    u.nav.clearHistory()
    if u.articlePending:
      u.pendingKind = visitUnrecorded
      u.pendingCursor = -1
    u.prefs.recents.setLen(0)
    u.prefs.lastTopic = ""
    if u.writable:
      u.persist()
      if u.writable:
        u.clearAck = u.writer.desiredGeneration
        u.acknowledge()
    if not u.writable: u.toast("History cleared for this session; saved state was not changed.")
    if u.nav.current.kind in {homePage, recentsPage} and u.viewValid: u.renderSimple()
    u.refreshActions()
  of "copy":
    if u.articleReady and help_shell_copy_selection(u.shell) == 0: u.toast("Select reader text first.")
  of "copy-code":
    if u.articleReady and value.len <= 64000:
      help_shell_copy(u.shell, value.cstring)
      u.toast("Code copied. Review before running.")
  of "link":
    if value.startsWith("help:") and validTopic(value[5..^1]):
      u.userIntent = true
      u.requestPage(PageRef(kind: guidePage, id: value[5..^1]))
    elif validAddress(value):
      help_shell_alert(u.shell, "External reference", value.cstring, "Copy address", "copy-address", value.cstring)
  of "copy-address":
    if validAddress(value):
      help_shell_copy(u.shell, value.cstring)
      u.toast("Address copied. Help does not open websites.")
  else: discard

proc eventCallback(ctx: pointer; event, value: cstring) {.cdecl, raises: [].} =
  try:
    if event == nil or value == nil: return
    # Widget callback strings are borrowed only during dispatch.
    if value.len > 64000: return
    owner(ctx).dispatch($event, $value)
  except CatchableError:
    if owner(ctx).closing: owner(ctx).finishClose(true)
    elif owner(ctx).shell != nil: owner(ctx).toast("The requested action is unavailable.")

proc commandCallback(ctx: pointer; argc: cint; argv: cstringArray): cint {.cdecl, raises: [].} =
  try:
    if argc < 1 or argc > 3 or owner(ctx).closing: return 1
    var args: seq[string]
    for i in 1..<int(argc): args.add($argv[i])
    let request = parseRequest(args)
    if request.kind notin {requestActivate, requestTopic}: return 2
    if request.kind == requestTopic:
      owner(ctx).userIntent = true
      owner(ctx).pendingTopic = request.topic
    owner(ctx).dispatch("activate", "")
    if owner(ctx).closing: return 1
    if request.kind == requestTopic and owner(ctx).metadataReady:
      owner(ctx).pendingTopic = ""
      owner(ctx).requestPage(PageRef(kind: guidePage, id: request.topic))
    return 0
  except CatchableError:
    return 1

proc exitImmediately(status: cint) {.importc: "_exit", cdecl, header: "<unistd.h>", noreturn.}

proc runHelp*(args: seq[string]): int =
  var u = Ui(nav: newNavigation(), prefs: defaultPreferences(), theme: fallbackTheme(), matchCursor: -1)
  u.app = help_application_new(HelpAppId, commandCallback, eventCallback, addr u)
  if u.app == nil: return 1
  try:
    if help_application_register(u.app) == 0:
      stderr.writeLine("labwc-help: cannot acquire admitted session application identity")
      return 1
    var argv = @["labwc-help"]
    argv.add(args)
    let raw = allocCStringArray(argv)
    try: result = int(help_application_run(u.app, cint(argv.len), raw))
    finally: deallocCStringArray(raw)
    if u.exitStatus != 0: result = u.exitStatus
  finally:
    for source in [u.contentSource, u.stateSource, u.termSource, u.intSource,
        u.metadataDeadline, u.stateDeadline, u.saveDeadline, u.indexDeadline,
        u.articleDeadline, u.queryDeadline, u.findDeadline, u.querySource, u.findSource,
        u.renderSource, u.saveSource, u.closeSource, u.drainSource]:
      help_remove_source(source)
    if u.contentLane != nil: u.contentLane.stop()
    if u.stateLane != nil: u.stateLane.stop()
    # The normal close path is asynchronous. Never block GTK or free shared
    # buffers under a stalled worker. Process exit is the final bound after
    # the close deadline; the manager still owns the service cgroup.
    if not u.workersDone():
      exitImmediately(1)
    if u.contentStarted: joinThread(u.contentThread)
    if u.stateStarted: joinThread(u.stateThread)
    if u.contentLane != nil: freeLane(u.contentLane)
    if u.stateLane != nil: freeLane(u.stateLane)
    if u.shell != nil: help_shell_free(u.shell)
    help_application_free(u.app)
