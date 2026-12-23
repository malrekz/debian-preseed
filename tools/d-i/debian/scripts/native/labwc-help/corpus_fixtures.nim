## Full shipped corpus fixture and bounded headless latency observations.
## The runner stages inert, rendered copies in its isolated working directory.
import std/[json, monotimes, os, sets, unicode]
import content, markup, search_index, unicode_text, wire

let root = "fixture-corpus"
let rawCatalog = readFile(root / "catalog.json")
let catalog = parseCatalog(rawCatalog)
doAssert catalog.topics.len == 47 and catalog.categories.len == 8
var total = rawCatalog.len
var builder: IndexBuilder
var indexNs = 0'i64
for topic in catalog.topics:
  let raw = readFile(root / topic.file)
  total.chargeLibrary(raw.len)
  var doc = prepareDocument(parseGuide(raw), catalog.topicIds)
  let restored = unpackDocument(packDocument(doc), catalog.topicIds)
  doAssert restored.blocks == doc.blocks
  var lengths: seq[int]
  for part in doc.blocks:
    for line in part.lines:
      var visible = ""
      for run in line: visible.add(run.text)
      lengths.add(runeLen(visible))
  let found = unpackMatches(findDocument(doc, "the"))
  if not found.exact: doAssert found.matches.len == 0
  for hit in found.matches:
    doAssert hit.line < lengths.len
    doAssert hit.first >= 0 and hit.last <= lengths[hit.line] and hit.first < hit.last
  let begin = getMonoTime().ticks
  builder.addDocument(topic, move(doc.visible))
  indexNs += getMonoTime().ticks - begin
  doAssert doc.visible.len == 0
  doAssert unpackDocument(packDocument(doc), catalog.topicIds).blocks == doc.blocks
let finishBegin = getMonoTime().ticks
let index = finish(move(builder))
indexNs += getMonoTime().ticks - finishBegin
# Every article must be discoverable through its indexed metadata.
for topic in catalog.topics:
  let results = unpackResults(packResults(index.search(topic.keywords[0])), catalog.topicIds)
  var found = false
  for hit in results:
    if hit.id == topic.id: found = true
  doAssert found, topic.id
doAssert index.search("zzqhelpfixtureunknownzzq").len == 0
doAssert index.search("").len == 0
let queries = ["desktop", "waybar", "network", "app", "apparmor", "storage",
  "systemd", "apt", "desktop wayland", "ctrl", "zzqhelpfixtureunknownzzq"]
var rows = newJArray()
var expected: seq[string]
for query in queries:
  let wire = packResults(index.search(query))
  expected.add(wire)
  let hits = unpackResults(wire, catalog.topicIds)
  var ranks = newJArray()
  for hit in hits: ranks.add(%*[hit.id, hit.score])
  rows.add(%*{"query": query, "ranking": ranks})
var latency: seq[int64]
for pass in 0..<30:
  for i, query in queries:
    let begin = getMonoTime().ticks
    let matches = index.search(query)
    latency.add(getMonoTime().ticks - begin)
    doAssert matches.len <= 100
    doAssert packResults(matches) == expected[i]
# All bytes here come from the inert, public fixture corpus. No production
# telemetry or fixture-only output is linked into the installed executable.
echo encodeWire(%*{"corpus_articles": catalog.topics.len, "corpus_bytes": total,
  "index_ns": indexNs, "queries": rows, "query_samples_ns": latency})
