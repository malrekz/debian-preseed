## Immutable compact term dictionary and sorted postings. One content owner
## constructs and queries the index. No per-prefix copies, GTK or I/O.
import std/[algorithm, tables, strutils, unicode]
import bounded_json
import content, markup, unicode_text, contract

const
  MaxDocuments = 256
  MaxTerms = 300_000
  MaxPostings = 600_000
  MaxTermBytes = 32 * 1024 * 1024
  MaxWork = 2_000_000

type
  Posting = object
    # The corpus and score bounds fit signed 32-bit values. Using a compact
    # fixed layout keeps the extra snippet offset from expanding postings
    # on 64-bit targets. -1 means no verified original body occurrence.
    article, weight, bodyOffset: int32
  Term = object
    word: string
    postings: seq[Posting]
  SearchDocument = object
    # Keep only fields needed after indexing. Keywords, category, related
    # links and decorative metadata remain in the admitted catalog.
    id, title, summary, normalizedTitle, visible: string
    order: int
  SearchIndex* = object
    documents: seq[SearchDocument]
    terms: seq[Term]
  IndexBuilder* = object
    docs: seq[SearchDocument]
    table: Table[string, seq[Posting]]
    postings, termBytes, sourceBytes: int
  SearchResult* = object
    id*, title*, snippet*: string
    score*: int

proc addField(counts: var Table[string, int]; value: string; weight: int;
    cancelled: CancelProbe) =
  var field = initCountTable[string]()
  for token in words(unicode_text.normalize(value), cancelled):
    if field.getOrDefault(token) < 8: field.inc(token)
  for token, count in field:
    counts.mgetOrPut(token, 0) += count * weight

proc addBody(counts: var Table[string, int]; offsets: var Table[string, int];
             visible: string; cancelled: CancelProbe) =
  # Map each document once, on the content lane. Retain one original byte
  # offset per body term, not the full grapheme map. Even if the map cannot
  # be proven exact, the normalized term dictionary remains authoritative.
  let mapped = mapText(visible, cancelled)
  var field = initCountTable[string]()
  for token in wordSpans(mapped.normalized, cancelled):
    let word = mapped.normalized[token.first..<token.last]
    if field.getOrDefault(word) == 0 and mapped.exact:
      var span: TextRange
      if mapped.sourceRange(token.first, token.last, span):
        offsets[word] = span.first
    if field.getOrDefault(word) < 8: field.inc(word)
  for word, count in field: counts.mgetOrPut(word, 0) += count

proc addDocument*(builder: var IndexBuilder; topic: Topic; visible: sink string;
    cancelled: CancelProbe = nil) =
  ## The runtime can transfer the flattened text into the index without
  ## retaining another copy in its reader cache.
  if cancelled != nil and cancelled(): invalid("index construction stopped")
  if builder.docs.len >= MaxDocuments or visible.len > MaxLibraryBytes - builder.sourceBytes:
    invalid("search document budget exceeded")
  builder.sourceBytes += visible.len
  var counts = initTable[string, int]()
  counts.addField(topic.title, 20, cancelled)
  counts.addField(topic.summary, 8, cancelled)
  counts.addField(topic.keywords.join(" "), 12, cancelled)
  var offsets = initTable[string, int]()
  counts.addBody(offsets, visible, cancelled)
  let article = builder.docs.len
  var scanned = 0
  for token, score in counts:
    if (scanned and 1023) == 0 and cancelled != nil and cancelled():
      invalid("index construction stopped")
    inc scanned
    if token notin builder.table:
      if builder.table.len >= MaxTerms or token.len > MaxTermBytes - builder.termBytes:
        invalid("search vocabulary budget exceeded")
      builder.termBytes += token.len
    if builder.postings >= MaxPostings: invalid("search posting budget exceeded")
    builder.table.mgetOrPut(token, @[]).add(Posting(article: int32(article),
      weight: int32(score), bodyOffset: int32(offsets.getOrDefault(token, -1))))
    inc builder.postings
  builder.docs.add(SearchDocument(id: topic.id, title: topic.title, summary: topic.summary,
    normalizedTitle: unicode_text.normalize(topic.title), order: topic.order, visible: move(visible)))

proc addDocument*(builder: var IndexBuilder; topic: Topic; doc: Document;
    cancelled: CancelProbe = nil) =
  # Pure callers that still need the flattened projection keep their own
  # copy; the content lane uses the consuming string overload.
  builder.addDocument(topic, doc.visible, cancelled)

proc finish*(builder: sink IndexBuilder; cancelled: CancelProbe = nil): SearchIndex =
  if cancelled != nil and cancelled(): invalid("index construction stopped")
  result.documents = move(builder.docs)
  result.terms = newSeqOfCap[Term](builder.table.len)
  for key, postings in builder.table.mpairs:
    if (result.terms.len and 1023) == 0 and cancelled != nil and cancelled():
      invalid("index construction stopped")
    result.terms.add(Term(word: key, postings: move(postings)))
  result.terms.sort(proc(a, b: Term): int = cmp(a.word, b.word))
  if cancelled != nil and cancelled(): invalid("index construction stopped")

proc lowerBound(index: SearchIndex; word: string): int =
  var hi = index.terms.len
  while result < hi:
    let mid = result + (hi-result) div 2
    if index.terms[mid].word < word: result = mid + 1
    else: hi = mid

proc snippet(doc: SearchDocument; offset: int): string =
  # No full-document normalization, allocation or scan on this hot path.
  # The index supplied a verified offset at a UTF-8 grapheme boundary.
  template display: untyped = doc.visible
  if offset < 0 or offset >= display.len: return doc.summary
  var start = offset
  var backRem = 50
  while backRem > 0:
    dec backRem
    if start == 0: break
    dec start
    while start > 0 and (ord(display[start]) and 0xC0) == 0x80: dec start
  var stop = start
  var fwdRem = 220
  while fwdRem > 0:
    dec fwdRem
    if stop >= display.len: break
    stop += runeLenAt(display, stop)
  result = newStringOfCap(stop-start+6)
  if start>0:result.add("…")
  let first=result.len
  result.setLen(first+stop-start)
  if stop>start:
    copyMem(addr result[first],unsafeAddr display[start],stop-start)
  for i in first..<result.len:
    if result[i]=='\n':result[i]=' '
  if stop<display.len:result.add("…")

proc search*(index: SearchIndex; input: string; cancelled: CancelProbe = nil): seq[SearchResult] =
  if cancelled != nil and cancelled(): invalid("search superseded")
  let phrase = queryText(input)
  # At most twelve unique words: a small linear set avoids a hash table.
  var query=newSeqOfCap[string](12)
  var count=0
  for word in words(phrase,cancelled):
    inc count
    if word notin query:query.add(word)
    if count>=64 or query.len>=12:break
  let documentCount=index.documents.len
  if query.len==0 or documentCount==0:return
  if documentCount>MaxDocuments:invalid("search document budget exceeded")
  # The index has a fixed corpus bound. Reuse score scratch per word;
  # no query-term allocations proportional to corpus size.
  var total,matched,firstBody,scores:array[MaxDocuments,int]
  for i in 0..<documentCount:firstBody[i] = -1
  var work=0
  for word in query:
    for i in 0..<documentCount:scores[i]=0
    var pos = index.lowerBound(word)
    while pos < index.terms.len and index.terms[pos].word.startsWith(word):
      let exact = index.terms[pos].word == word
      for posting in index.terms[pos].postings:
        inc work
        if (work and 1023) == 0 and cancelled != nil and cancelled(): invalid("search superseded")
        if work > MaxWork: invalid("search query exceeds work budget")
        let article = int(posting.article)
        let weight = int(posting.weight)
        let offset = int(posting.bodyOffset)
        scores[article] += (if exact: weight else: max(1, weight div 3))
        if offset >= 0 and (firstBody[article] < 0 or offset < firstBody[article]):
          firstBody[article] = offset
      inc pos
    var any = false
    for i in 0..<documentCount:
      if scores[i]>0:
        inc matched[i]
        total[i]+=scores[i]
        any=true
    if not any: return
  type Ranked=tuple[article,score,order:int;id:string]
  var ranked=newSeqOfCap[Ranked](documentCount)
  for i,doc in index.documents:
    if matched[i]==query.len:
      ranked.add((article:i,score:total[i]+(if phrase in doc.normalizedTitle:100 else:0),
        order:doc.order,id:doc.id))
  # A noncapturing comparator never retains or copies the complete index.
  ranked.sort(proc(a,b:Ranked):int =
    result=cmp(b.score,a.score)
    if result==0:result=cmp(a.order,b.order)
    if result==0:result=cmp(a.id,b.id))
  result=newSeqOfCap[SearchResult](min(100,ranked.len))
  for i in 0..<min(100,ranked.len):
    if cancelled != nil and cancelled(): invalid("search superseded")
    let item = ranked[i]
    template doc: untyped = index.documents[item.article]
    result.add(SearchResult(id: doc.id, title: doc.title, score: item.score,
      snippet: snippet(doc, firstBody[item.article])))
