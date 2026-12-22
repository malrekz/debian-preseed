## Pure in-session navigation. Only admitted destinations enter history.
import std/[math, sets]
import contract

type
  PageKind* = enum homePage, guidePage, categoryPage, bookmarksPage, recentsPage, unavailablePage
  PageRef* = object
    kind*: PageKind
    id*: string
  HistoryEntry* = object
    page*: PageRef
    scroll*: float64
  History* = object
    entries*: seq[HistoryEntry]
    position*: int
  Navigation* = object
    current*: PageRef
    history*: History
    cleared*: bool
  StartupHistory* = object
    history*: History
    sessionIndices*: seq[int] # maps even pending Back/Forward destinations

func newNavigation*(): Navigation =
  Navigation(current: PageRef(kind: homePage), history: History(position: -1))

func safeScroll*(value: float64): float64 =
  if classify(value) in {fcNan, fcInf, fcNegInf}: return 0
  clamp(value, 0.0, 1_000_000.0)

func admitted*(page: PageRef; topics, categories: HashSet[string]): bool =
  case page.kind
  of homePage, bookmarksPage, recentsPage: page.id.len == 0
  of guidePage: validTopic(page.id) and page.id in topics
  of categoryPage: validComponent(page.id) and page.id in categories
  of unavailablePage: false

func hasCurrentHistory*(nav: Navigation): bool =
  let pos = nav.history.position
  not nav.cleared and pos >= 0 and pos < nav.history.entries.len and
    nav.history.entries[pos].page == nav.current

proc selectHistory*(nav: var Navigation; page: PageRef; cursor: int): bool =
  if cursor < 0 or cursor >= nav.history.entries.len or
      nav.history.entries[cursor].page != page: return false
  nav.history.position = cursor
  nav.current = page
  nav.cleared = false
  true

proc adoptStoredHistory*(nav: var Navigation; stored: History) =
  ## The saved cursor is a logical recovery target, not a claim that its
  ## article has already rendered. The controller invalidates the old
  ## visible scroll before adopting it and only renders after admission.
  nav.history = stored
  if stored.position >= 0 and stored.position < stored.entries.len:
    discard nav.selectHistory(stored.entries[stored.position].page, stored.position)

proc remember*(nav: var Navigation; scroll: float64) =
  if nav.hasCurrentHistory:
    nav.history.entries[nav.history.position].scroll = safeScroll(scroll)

proc visit*(nav: var Navigation; page: PageRef; scroll: float64;
    topics, categories: HashSet[string]): bool =
  if not admitted(page, topics, categories): return false
  nav.remember(scroll)
  if not nav.cleared and nav.history.position >= 0 and
      nav.history.entries[nav.history.position].page == page:
    nav.current = page
    return true
  nav.history.entries.setLen(nav.history.position + 1)
  nav.history.entries.add(HistoryEntry(page: page))
  if nav.history.entries.len > 100: nav.history.entries.delete(0)
  nav.history.position = nav.history.entries.high
  nav.current = page
  nav.cleared = false
  true

proc moveHistory*(nav: var Navigation; delta: int; scroll: float64): bool =
  if delta notin [-1, 1]: return false
  let target = nav.history.position + delta
  if target < 0 or target >= nav.history.entries.len: return false
  nav.remember(scroll)
  nav.selectHistory(nav.history.entries[target].page, target)

proc clearHistory*(nav: var Navigation) =
  ## Keep the visible page without recreating a durable visit on close.
  nav.history = History(position: -1)
  nav.cleared = true

proc mergeStartupHistory*(stored, session: History): StartupHistory =
  ## A user may navigate while the private-state owner reads disk. Preserve
  ## the session's entire timeline (including forward entries), and keep an
  ## explicit cursor map for any article request already in flight.
  result.history = stored
  if session.entries.len == 0: return
  result.history.entries.setLen(stored.position + 1)
  for i, entry in session.entries:
    if i == 0 and result.history.entries.len > 0 and
        result.history.entries[^1].page == entry.page:
      result.history.entries[^1] = entry
    else:
      result.history.entries.add(entry)
    result.sessionIndices.add(result.history.entries.high)
  let dropped = max(0, result.history.entries.len - 100)
  if dropped > 0:
    result.history.entries = result.history.entries[dropped..^1]
    for index in result.sessionIndices.mitems: index -= dropped
  result.history.position = if session.position >= 0:
      result.sessionIndices[session.position] else: -1

proc visitWithoutHistory*(nav: var Navigation; page: PageRef;
    topics, categories: HashSet[string]): bool =
  result = false
  ## Clear-history confirmation supersedes the recording of a visit already
  ## in flight, not the user's request to see that guide. This is only
  ## admitted after a successful article read, never on a failed destination.
  if not nav.cleared or not admitted(page, topics, categories): return false
  nav.current = page
  result = true
