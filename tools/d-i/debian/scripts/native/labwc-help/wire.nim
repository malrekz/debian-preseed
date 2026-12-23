## Bounded, internal worker projections. These messages originate only from
## owned lanes, never from the session bus or user-supplied JSON.
import std/[json, sets, unicode]
import bounded_json
import content, markup, search_index, unicode_text, contract

import reader_wire
export reader_wire

type
  Match* = object
    line*, first*, last*: int # GTK character offsets, not byte offsets
  FindLine = object
    visible: string
    mapped: MappedText
  FindIndex* = object
    # Worker-local, at most one admitted article. Never serialized or
    # transferred to GTK. The source-byte limit also bounds span count.
    lines: seq[FindLine]

proc packResults*(results: seq[SearchResult]): string =
  var rows = newJArray()
  for item in results:
    rows.add(%*{"id": item.id, "title": item.title, "snippet": item.snippet, "score": item.score})
  encodeWire(rows)

proc unpackResults*(raw: string; topics: HashSet[string]): seq[SearchResult] =
  let data = decodeWire(raw)
  requireArray(data, 0, 100)
  for row in data:
    exactKeys(row, ["id", "title", "snippet", "score"])
    let id = requireText(row["id"], 1, 100)
    if id notin topics: invalid("invalid search result")
    result.add(SearchResult(id: id, title: docText(row["title"], 160),
      snippet: docText(row["snippet"], 500), score: requireInt(row["score"], 0, int(high(int32)))))

proc buildFindIndex*(doc: Document; cancelled: CancelProbe = nil): FindIndex =
  var sourceBytes = 0
  var normalizedBytes = 0
  for part in doc.blocks:
    for line in part.lines:
      if cancelled != nil and cancelled(): invalid("find superseded")
      if result.lines.len >= 8192: invalid("find line budget exceeded")
      var item: FindLine
      for run in line:
        if run.text.len > MaxArticleBytes - sourceBytes:
          invalid("find source budget exceeded")
        sourceBytes += run.text.len
        item.visible.add(run.text)
      item.mapped = mapText(item.visible, cancelled)
      if item.mapped.normalized.len > MaxNormalizedBytes - normalizedBytes:
        invalid("find normalization budget exceeded")
      normalizedBytes += item.mapped.normalized.len
      result.lines.add(move(item))

proc findDocument*(index: FindIndex; query: string; cancelled: CancelProbe = nil): string =
  ## Cross-inline matches within one line; no cross-block/list-item match.
  ## Character offsets advance monotonically through each line. Reuse
  ## the verified maps while typing and normalize the query exactly once.
  if cancelled != nil and cancelled(): invalid("find superseded")
  let needle = queryText(query)
  var items = newJArray()
  var truncated = false
  var exact = true
  if needle.len != 0:
    for lineNumber, line in index.lines:
      if cancelled != nil and cancelled(): invalid("find superseded")
      let found = findMappedRanges(line.mapped, needle, 4096 - items.len, cancelled)
      if not found.exact:
        exact = false
        break
      var cursor = 0
      var chars = 0
      for span in found.ranges:
        while cursor < span.first:
          cursor += runeLenAt(line.visible, cursor)
          inc chars
        let last = chars + runeLen(line.visible[span.first..<span.last])
        items.add(%*[lineNumber, chars, last])
      if found.truncated:
        truncated = true
        break
  if not exact:
    items = newJArray()
    truncated = false
  encodeWire(%*{"matches": items, "truncated": truncated, "exact": exact})

proc findDocument*(doc: Document; query: string; cancelled: CancelProbe = nil): string =
  let index = buildFindIndex(doc, cancelled)
  findDocument(index, query, cancelled)

proc unpackMatches*(raw: string): tuple[matches: seq[Match], truncated, exact: bool] =
  let data = decodeWire(raw)
  exactKeys(data, ["matches", "truncated", "exact"])
  result.truncated = requireBool(data["truncated"])
  result.exact = requireBool(data["exact"])
  requireArray(data["matches"], 0, 4096)
  for row in data["matches"]:
    requireArray(row, 3, 3)
    let line = requireInt(row[0], 0, 8191)
    let first = requireInt(row[1], 0, 64000)
    let last = requireInt(row[2], first+1, 64000)
    result.matches.add(Match(line: line, first: first, last: last))
