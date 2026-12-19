## Pure GLib/Pango-backed regression cases; no desktop or filesystem access.
import std/[sets, unittest, strutils, unicode]
import bounded_json
import content, markup, unicode_text, search_index, wire

suite "Help visible text and Unicode search":
  test "restricted markup and explicit links":
    let ids = toHashSet(["a.b"])
    let runs = parseInline("Read **this** [guide](help:a.b) and [site](https://example.org/a%20b).", ids)
    check runs.len == 7
    check runs[1].kind == inlineStrong
    check runs[3].target == "a.b"
    expect DataError:
      discard parseInline("[bad](file:///etc/passwd)", ids)
    expect DataError:
      discard parseInline("[bad](help:a.c)", ids)
    expect DataError:
      discard parseInline("[bad](javascript:alert(1))", ids)
    expect DataError:
      discard parseInline("[bad](http://example.org/guide)", ids)
    for address in ["https://@example.org/", "https://example.org:444/", "https://example.org/#x",
        "https://example.org/%0a", "https://example.org/%zz", "https://example.org\\bad"]:
      check not validAddress(address)
  test "full normalization and valid source spans":
    check unicode_text.normalize("Å") == unicode_text.normalize("A\u030a")
    check unicode_text.normalize("Straße") == "strasse"
    check unicode_text.normalize("ﬃ") == "ffi"
    let source = "A\u030a Straße"
    let matches = findRanges(source, "å")
    check matches.exact
    check matches.ranges.len == 1
    check source[matches.ranges[0].first..<matches.ranges[0].last] == "A\u030a"
    let folded = findRanges("Straße", "ss")
    check folded.exact
    check folded.ranges.len == 1
    let original = "Straße"
    check original[folded.ranges[0].first..<folded.ranges[0].last] == "ß"
  test "visible-only stable weighted ranking":
    let ids = toHashSet(["a.b", "a.c"])
    let one = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"paragraph","text":"Read [guide](help:a.c) about Ångström."}]}"""), ids)
    let two = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"paragraph","text":"Ångström and other units."}]}"""), ids)
    var builder: IndexBuilder
    builder.addDocument(Topic(id: "a.b", title: "Ångström guide", order: 2), one)
    builder.addDocument(Topic(id: "a.c", title: "Other units", order: 1), two)
    let index = finish(move(builder))
    check index.search("A\u030ang")[0].id == "a.b"
    check index.search("guide units").len == 0
    check index.search("help").len == 0
    check index.search("  ").len == 0

  test "consumed search projection preserves reader and find ownership":
    let ids = toHashSet(["a.b"])
    var doc = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"paragraph","text":"Read **Straße** and [guide](help:a.b)."}]}"""), ids)
    let reader = packDocument(doc)
    let found = findDocument(doc, "ss")
    let topic = Topic(id: "a.b", title: "Mixed Case Guide", summary: "Fixture", order: 2)
    var copyBuilder, movedBuilder: IndexBuilder
    copyBuilder.addDocument(topic, doc)
    movedBuilder.addDocument(topic, move(doc.visible))
    check doc.visible.len == 0
    check packDocument(doc) == reader
    check findDocument(doc, "ss") == found
    let copied = finish(move(copyBuilder))
    let transferred = finish(move(movedBuilder))
    for query in ["strasse", "mixed case", "guide", "fixture", "absent"]:
      check packResults(copied.search(query)) == packResults(transferred.search(query))
    let matches = transferred.search("strasse")
    require matches.len == 1
    check matches[0].title == "Mixed Case Guide"
    check matches[0].snippet.contains("Straße")

  test "golden native scores, ties and complete long terms":
    var builder: IndexBuilder
    let longTerm = repeat("a", 40) & "b"
    builder.addDocument(Topic(id: "a.b", title: "Labwc", order: 2),
      Document(visible: "Labwc " & longTerm & " matched"))
    builder.addDocument(Topic(id: "a.c", title: "Other", order: 1),
      Document(visible: "Labwc matched"))
    builder.addDocument(Topic(id: "a.d", title: "Other", order: 0),
      Document(visible: "Labwc matched"))
    let index = finish(move(builder))
    let ranked = index.search("labwc")
    check ranked.len == 3
    check ranked[0].id == "a.b"
    check ranked[0].score == 121
    check ranked[1].id == "a.d"
    check ranked[1].score == 1
    check ranked[2].id == "a.c"
    let duplicates=index.search("labwc labwc")
    require duplicates.len==3
    # Duplicate words do not add weight; the longer phrase does not
    # match the one-word title and therefore receives no phrase bonus.
    check duplicates[0].id=="a.b" and duplicates[0].score==21
    check duplicates[1].id=="a.d" and duplicates[1].score==1
    let both=index.search("labwc matched")
    require both.len==3
    check both[0].score==22 and both[1].score==2
    check index.search("labwc absent").len==0
    check index.search(longTerm & " matched").len == 1
    check index.search(repeat("a", 40) & "c").len == 0
    check index.search(longTerm & " absent").len == 0

  test "bounded corpus ranking retains stable result cap":
    var builder:IndexBuilder
    for i in 0..<256:
      builder.addDocument(Topic(id:"fixture." & $i,title:"Common",order:i),
        Document(visible:"common"))
    expect DataError:
      builder.addDocument(Topic(id:"extra",title:"Common"),Document(visible:"common"))
    let index=finish(move(builder))
    let ranked=index.search("common")
    require ranked.len==100
    check ranked[0].id=="fixture.0"
    check ranked[99].id=="fixture.99"
    check index.search("common missing").len==0

  test "snippet offsets remain original Unicode and metadata-only matches use summaries":
    let body = repeat("unrelated ", 35) & "A\u030angstro\u0308m Straße and the next line.\nSecond line."
    let doc = Document(visible: body)
    var builder: IndexBuilder
    builder.addDocument(Topic(id: "a.b", title: "Measurement",
      summary: "Metadata-only description.", keywords: @["metadata-only"]), doc)
    let index = finish(move(builder))
    let matched = index.search("ångstr")
    check matched.len == 1
    check matched[0].snippet.startsWith("…")
    check "A\u030angstro\u0308m" in matched[0].snippet
    check validateUtf8(matched[0].snippet) == -1
    check '\n' notin matched[0].snippet
    check index.search("strasse")[0].snippet.contains("Straße")
    check index.search("measurement")[0].snippet == "Metadata-only description."
    check index.search("strasse nonexistent").len == 0

  test "superseded search and find stop without publishing a partial result":
    let ids = toHashSet(["a.b"])
    let doc = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"paragraph","text":"first matching line"},{"type":"paragraph","text":"second matching line"}]}"""), ids)
    var builder: IndexBuilder
    builder.addDocument(Topic(id: "a.b", title: "matching", summary: "fixture"), doc)
    let index = finish(move(builder))
    expect DataError:
      discard index.search("matching", proc(): bool {.gcsafe.} = true)
    expect DataError:
      discard findDocument(doc, "matching", proc(): bool {.gcsafe.} = true)
    check index.search("matching").len == 1
    check unpackMatches(findDocument(doc, "matching")).matches.len == 2

  test "in-guide cache preserves verified ranges across queries":
    let ids = toHashSet(["a.b"])
    let doc = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"paragraph","text":"**Straße** A\u030a"},{"type":"paragraph","text":"Another Straße."}]}"""), ids)
    let cached = buildFindIndex(doc)
    let one = unpackMatches(findDocument(cached, "ss"))
    check one.exact
    check not one.truncated
    check one.matches == @[Match(line: 0, first: 4, last: 5), Match(line: 1, first: 12, last: 13)]
    let two = unpackMatches(findDocument(cached, "å"))
    check two.exact
    check two.matches == @[Match(line: 0, first: 7, last: 9)]
    check unpackMatches(findDocument(cached, "")).matches.len == 0
    check unpackMatches(findDocument(cached, "absent")).matches.len == 0
    check findDocument(cached, "ss") == findDocument(doc, "ss")

  test "match cap indicates only an actual extra match":
    let ids = toHashSet(["a.b"])
    var guide = Guide(status: guideReady, blocks: @[
      GuideBlock(kind: code, text: repeat("a", 4096)),
      GuideBlock(kind: paragraph, text: "unrelated")])
    # The second block must truly lack the search needle.
    guide.blocks[1] = GuideBlock(kind: paragraph, text: "xyz")
    let atLimit = unpackMatches(findDocument(buildFindIndex(prepareDocument(guide, ids)), "a"))
    check atLimit.exact
    check atLimit.matches.len == 4096
    check not atLimit.truncated
    guide.blocks[1] = GuideBlock(kind: paragraph, text: "a")
    let overLimit = unpackMatches(findDocument(buildFindIndex(prepareDocument(guide, ids)), "a"))
    check overLimit.matches.len == 4096
    check overLimit.truncated

  test "find index construction is cancellable and bounded":
    let doc = Document(blocks: @[ReaderBlock(kind: paragraph, lines: @[
      @[InlineRun(kind: inlinePlain, text: "fixture")]])])
    expect DataError:
      discard buildFindIndex(doc, proc(): bool {.gcsafe.} = true)
    let tooLarge = Document(blocks: @[ReaderBlock(kind: paragraph, lines: @[
      @[InlineRun(kind: inlinePlain, text: repeat("x", MaxArticleBytes + 1))]])])
    expect DataError:
      discard buildFindIndex(tooLarge)

  test "reader wire preserves inline runs and rejects inconsistent block shapes":
    let ids = toHashSet(["a.b"])
    let doc = prepareDocument(parseGuide("""{"version":1,"blocks":[{"type":"heading","level":2,"text":"Title"},{"type":"paragraph","text":"Read [guide](help:a.b) and **bold**."},{"type":"code","text":"a\nb"}]}"""), ids)
    check unpackDocument(packDocument(doc), ids).blocks == doc.blocks
    for raw in [
      """[[1,0,[[[0,"heading",""]]]]]""",
      """[[0,2,[[[0,"paragraph",""]]]]]""",
      """[[2,0,[[[1,"code",""]]]]]""",
      """[[2,0,[[[0,"a",""],[0,"b",""]]]]]""",
      """[[0,0,[[[0,"one",""]],[[0,"two",""]]]]]""",
      """[[0,0,[[[4,"unknown","a.c"]]]]]""",
      """[[0,0,[[[5,"unsafe","file:///etc/passwd"]]]]]"""]:
      expect DataError:
        discard unpackDocument(raw, ids)

  test "markup amplification is rejected before indexing or publication":
    let ids = toHashSet(["a.b"])
    let guide = Guide(status: guideReady, blocks: @[
      GuideBlock(kind: paragraph, text: repeat("*a* ", 2000)),
      GuideBlock(kind: paragraph, text: repeat("*a* ", 2000)),
      GuideBlock(kind: paragraph, text: repeat("*a* ", 1000))])
    expect DataError:
      discard prepareDocument(guide, ids)

  test "long mixed text checks cancellation inside one grapheme map":
    let mixed = repeat("ASCII ", 1200) & "Ångström"
    let baseline = mapText(mixed)
    check baseline.exact
    check baseline.normalized == unicode_text.normalize(mixed)
    var checks = 0
    expect DataError:
      discard mapText(mixed, proc(): bool {.gcsafe.} =
        inc checks
        checks >= 6)
    check checks == 6

  test "a long token checks cancellation before yielding":
    var checks = 0
    expect DataError:
      for token in words(repeat("a", 9000), proc(): bool {.gcsafe.} =
          inc checks
          checks >= 3):
        discard token
    check checks == 3

  test "find within one large line responds to a superseded generation":
    let mapped = mapText(repeat("a", 8192))
    var checks = 0
    expect DataError:
      discard findMappedRanges(mapped, "a", 4096, proc(): bool {.gcsafe.} =
        inc checks
        checks >= 4)
    check checks == 4

  test "stopped corpus construction does not publish an index":
    var builder: IndexBuilder
    let doc = Document(visible: "fixture")
    expect DataError:
      builder.addDocument(Topic(id: "a.b", title: "fixture"), doc,
        proc(): bool {.gcsafe.} = true)
    builder = IndexBuilder()
    builder.addDocument(Topic(id: "a.b", title: "fixture"), doc)
    expect DataError:
      discard finish(move(builder), proc(): bool {.gcsafe.} = true)
