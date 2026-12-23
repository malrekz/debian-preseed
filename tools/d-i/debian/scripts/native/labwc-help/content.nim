## Typed version-one documentation admission. No I/O, GTK, or interpreter.
## bounded_json is the shared strict parser in native/labwc-appearance; the build owner
## stages that exact source under the unchanged import leaf.
import std/[json, strutils, unicode, sets, algorithm]
import bounded_json
import contract

const
  MaxCatalogBytes* = 256 * 1024
  MaxArticleBytes* = 128 * 1024
  MaxLibraryBytes* = 8 * 1024 * 1024
  CatalogLimits = JsonLimits(bytes: MaxCatalogBytes, depth: 8, nodes: 16384,
    members: 256, stringBytes: 2048)
  ArticleLimits = JsonLimits(bytes: MaxArticleBytes, depth: 8, nodes: 10000,
    members: 128, stringBytes: 64000)

type
  Category* = object
    id*, title*, icon*: string
    order*: int
  Topic* = object
    id*, category*, title*, summary*, icon*, file*, updated*: string
    order*: int
    keywords*, related*: seq[string]
  Catalog* = object
    categories*: seq[Category]
    topics*: seq[Topic]
    featured*: seq[string]
    topicIds*: HashSet[string]
  BlockKind* = enum paragraph, heading, code, warning, bulletList
  GuideBlock* = object
    case kind*: BlockKind
    of bulletList: items*: seq[string]
    of heading:
      headingText*: string
      level*: int
    else: text*: string
  GuideStatus* = enum guideReady, guideMissing, guideInvalid, guideUnsupported
  Guide* = object
    status*: GuideStatus
    blocks*: seq[GuideBlock]
  UnsupportedGuide* = object of DataError

proc docText*(node: JsonNode; maximum: int): string =
  if node == nil or node.kind != JString: invalid("expected documentation text")
  result = node.getStr()
  if result.len == 0 or result.len > maximum * 4 or
      validateUtf8(result) != -1 or runeLen(result) > maximum or
      strutils.strip(result).len == 0:
    invalid("invalid documentation text length")
  for r in result.runes:
    let n = int(r)
    if (n < 32 and n notin [9, 10]) or n in 127..159 or n in 0xD800..0xDFFF:
      invalid("invalid documentation control")

func decorativeIcon*(node: JsonNode): string =
  if node == nil or node.kind != JString: return ""
  let value = node.getStr()
  if value.len == 0 or value.len > 128 or
      value[0] notin {'a'..'z', 'A'..'Z', '0'..'9'}: return ""
  for ch in value:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '+', '-'}: return ""
  value

proc uniqueTexts(node: JsonNode; maximum, chars: int): seq[string] =
  requireArray(node, 0, maximum)
  var seen = initHashSet[string]()
  for item in node:
    let value = docText(item, chars)
    if value in seen: invalid("duplicate documentation list member")
    seen.incl(value)
    result.add(value)

func validDate(value: string): bool =
  if value.len != 10 or value[4] != '-' or value[7] != '-': return false
  for i, ch in value:
    if i != 4 and i != 7 and ch notin {'0'..'9'}: return false
  let year = parseInt(value[0..3])
  let month = parseInt(value[5..6])
  let day = parseInt(value[8..9])
  if year == 0 or month notin 1..12: return false
  var days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if year mod 4 == 0 and (year mod 100 != 0 or year mod 400 == 0):
    days[1] = 29
  day >= 1 and day <= days[month - 1]

proc parseCatalog*(raw: string): Catalog =
  let data = strictJson(raw, CatalogLimits)
  exactKeys(data, ["version", "categories", "articles", "featured"])
  discard requireInt(data["version"], 1, 1)
  requireArray(data["categories"], 1, 32)
  requireArray(data["articles"], 1, 256)
  var categories = initHashSet[string]()
  result.topicIds = initHashSet[string]()
  for entry in data["categories"]:
    exactKeys(entry, ["id", "title", "icon", "order"])
    let id = docText(entry["id"], 64)
    if not validComponent(id) or id in categories: invalid("invalid category identity")
    categories.incl(id)
    result.categories.add(Category(id: id, title: docText(entry["title"], 160),
      icon: decorativeIcon(entry["icon"]), order: requireInt(entry["order"], 0, 10000)))
  for entry in data["articles"]:
    exactKeys(entry, ["id", "category", "title", "summary", "keywords", "order",
      "icon", "related", "file", "updated"])
    let id = docText(entry["id"], MaxTopicBytes)
    let category = docText(entry["category"], 64)
    let file = docText(entry["file"], 128)
    let updated = docText(entry["updated"], 10)
    if not validTopic(id) or id in result.topicIds or category notin categories or
        file != "articles/" & id & ".json" or not validDate(updated):
      invalid("invalid documentation identity")
    result.topicIds.incl(id)
    result.topics.add(Topic(id: id, category: category, file: file, updated: updated,
      title: docText(entry["title"], 160), summary: docText(entry["summary"], 500),
      keywords: uniqueTexts(entry["keywords"], 32, 100),
      related: uniqueTexts(entry["related"], 12, 100),
      order: requireInt(entry["order"], 0, 10000), icon: decorativeIcon(entry["icon"])))
  for topic in result.topics:
    for id in topic.related:
      if id == topic.id or id notin result.topicIds: invalid("unresolved related topic")
  result.featured = uniqueTexts(data["featured"], 12, 100)
  for id in result.featured:
    if id notin result.topicIds: invalid("unresolved featured topic")
  result.categories.sort(proc(a, b: Category): int =
    result = cmp(a.order, b.order)
    if result == 0: result = cmp(a.id, b.id))
  result.topics.sort(proc(a, b: Topic): int =
    result = cmp(a.order, b.order)
    if result == 0: result = cmp(a.id, b.id))

proc parseGuide*(raw: string): Guide =
  ## Caller owns the aggregate library budget and catches per-guide DataError.
  let data = strictJson(raw, ArticleLimits)
  exactKeys(data, ["version", "blocks"])
  discard requireInt(data["version"], 1, 1)
  requireArray(data["blocks"], 1, 128)
  for entry in data["blocks"]:
    if entry.kind != JObject or not entry.hasKey("type"):
      invalid("invalid documentation block")
    let kind = requireText(entry["type"], 1, 16)
    case kind
    of "paragraph", "code", "warning":
      exactKeys(entry, ["type", "text"])
      let value = docText(entry["text"], if kind == "code": 16000 else: 8000)
      case kind
      of "paragraph": result.blocks.add(GuideBlock(kind: paragraph, text: value))
      of "code": result.blocks.add(GuideBlock(kind: code, text: value))
      else: result.blocks.add(GuideBlock(kind: warning, text: value))
    of "heading":
      exactKeys(entry, ["type", "text", "level"])
      result.blocks.add(GuideBlock(kind: heading, headingText: docText(entry["text"], 8000),
        level: requireInt(entry["level"], 2, 3)))
    of "list":
      exactKeys(entry, ["type", "items"])
      requireArray(entry["items"], 1, 64)
      var items: seq[string]
      for item in entry["items"]: items.add(docText(item, 2000))
      result.blocks.add(GuideBlock(kind: bulletList, items: move(items)))
    of "image":
      raise newException(UnsupportedGuide, "images are not admitted")
    else: invalid("unsupported documentation block")
  result.status = guideReady

proc chargeLibrary*(total: var int; bytes: int) =
  if total < 0 or total > MaxLibraryBytes or bytes < 0 or bytes > MaxLibraryBytes - total:
    invalid("documentation library exceeds size limit")
  total += bytes
