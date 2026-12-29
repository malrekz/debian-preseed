## Restricted XML token scanner for appearance-owned SVG and Pango markup.
## No entity expansion, DTD, namespace resolution, network or file access.
## Recognizes exact names, quoted attribute spans and balanced element paths.
import std/[strutils, sets, tables]
import bounded_json, spanedit

type
  Attribute* = object
    name*: string
    span*: ByteSpan
    value*: string
  Element* = object
    name*, identity*: string
    start*: int
    attributes*: seq[Attribute]
  XmlMode* = enum svgDocument, pangoFragment
  Frame = object
    name*, identity*: string
    children: Table[string, int]
  XmlParser = object
    raw: ptr string
    pos: int
    mode: XmlMode
    stack: seq[Frame]
    roots: int

const
  MaxXmlDepth = 32
  MaxXmlName = 128
  MaxXmlAttributes = 64
  XmlSpace = {' ', '\t', '\r', '\n'}
  NameStart = {'a'..'z', 'A'..'Z', '_'}
  NameChars = NameStart + {'0'..'9', '.', '-', ':'}

proc at(p: XmlParser; token: string): bool {.inline.} =
  result = false
  if p.pos < 0 or p.pos > p.raw[].len or token.len > p.raw[].len - p.pos:
    return
  for i in 0 ..< token.len:
    if p.raw[][p.pos + i] != token[i]: return
  result = true

proc skipSpace(p: var XmlParser) =
  while p.pos < p.raw[].len and p.raw[][p.pos] in XmlSpace: inc p.pos

proc require(p: var XmlParser; ch: char) =
  if p.pos >= p.raw[].len or p.raw[][p.pos] != ch:
    invalid("invalid XML delimiter")
  inc p.pos

proc name(p: var XmlParser): string =
  let first = p.pos
  if p.pos >= p.raw[].len or p.raw[][p.pos] notin NameStart:
    invalid("invalid XML name")
  inc p.pos
  while p.pos < p.raw[].len and p.raw[][p.pos] in NameChars:
    inc p.pos
    if p.pos - first > MaxXmlName: invalid("XML name exceeds limit")
  return p.raw[][first ..< p.pos]

proc attribute(p: var XmlParser): Attribute =
  result.name = p.name()
  p.skipSpace()
  p.require('=')
  p.skipSpace()
  if p.pos >= p.raw[].len or p.raw[][p.pos] notin {'"', '\''}:
    invalid("XML attribute requires quotes")
  let quote = p.raw[][p.pos]
  inc p.pos
  let first = p.pos
  while p.pos < p.raw[].len and p.raw[][p.pos] != quote:
    if p.raw[][p.pos] == '<' or ord(p.raw[][p.pos]) < 32 and p.raw[][p.pos] notin XmlSpace:
      invalid("invalid XML attribute text")
    if p.pos - first >= 32768: invalid("XML attribute exceeds limit")
    inc p.pos
  if p.pos >= p.raw[].len: invalid("unterminated XML attribute")
  result.span = (first, p.pos)
  result.value = slice(p.raw[], result.span)
  inc p.pos

proc parseElements*(raw: string; mode: XmlMode): seq[Element] =
  documentInput(raw)
  if mode == pangoFragment and raw.len > 32768: invalid("Pango fragment exceeds limit")
  var p = XmlParser(raw: unsafeAddr raw, mode: mode)
  # Synthetic root gives each top-level element a stable sibling identity.
  p.stack.add(Frame(identity: "", children: initTable[string, int]()))
  while p.pos < raw.len:
    if raw[p.pos] != '<':
      if mode == svgDocument and p.stack.len == 1 and raw[p.pos] notin XmlSpace:
        invalid("unexpected text outside SVG root")
      if ord(raw[p.pos]) < 32 and raw[p.pos] notin XmlSpace:
        invalid("invalid XML text")
      inc p.pos
      continue
    if p.at("<!--"):
      let finish = raw.find("-->", p.pos + 4)
      if finish < 0: invalid("unterminated XML comment")
      let internal = raw.find("--", p.pos + 4)
      if internal != finish: invalid("invalid XML comment")
      p.pos = finish + 3
      continue
    # Reject processing instructions, DTD, declarations and CDATA.
    # This is an appearance-specific restricted scanner, not a general XML reader.
    if p.at("<!") or p.at("<?"): invalid("unsupported XML declaration")
    let start = p.pos
    inc p.pos
    if p.at("/"):
      inc p.pos
      let closing = p.name()
      p.skipSpace()
      p.require('>')
      if p.stack.len == 1 or p.stack[^1].name != closing:
        invalid("unbalanced XML closing element")
      discard p.stack.pop()
      continue
    var element = Element(name: p.name(), start: start)
    if ':' in element.name: invalid("prefixed XML element is unsupported")
    if p.stack.len == 1:
      inc p.roots
      if mode == svgDocument and (p.roots != 1 or element.name != "svg"):
        invalid("invalid SVG root element")
    let ordinal = p.stack[^1].children.getOrDefault(element.name)
    p.stack[^1].children[element.name] = ordinal + 1
    element.identity = p.stack[^1].identity & "/" & element.name & ":" & $ordinal
    var names = initHashSet[string]()
    var empty = false
    while true:
      let before = p.pos
      p.skipSpace()
      if p.at("/>"):
        p.pos += 2
        empty = true
        break
      if p.at(">"):
        inc p.pos
        break
      if p.pos == before or names.len >= MaxXmlAttributes:
        invalid("invalid XML attribute separator or count")
      let attr = p.attribute()
      if names.containsOrIncl(attr.name): invalid("duplicate XML attribute")
      element.attributes.add(attr)
    if mode == svgDocument:
      for attr in element.attributes:
        if attr.name == "xmlns":
          if p.stack.len != 1 or attr.value != "http://www.w3.org/2000/svg":
            invalid("unexpected SVG namespace")
        elif attr.name.startsWith("xmlns:") or ':' in attr.name:
          invalid("prefixed SVG attribute is unsupported")
      if p.stack.len == 1 and "xmlns" notin names:
        invalid("missing SVG namespace")
    elif "xmlns" in names:
      invalid("unexpected Pango namespace")
    if result.len >= MaxDocumentEntries: invalid("XML element count exceeds limit")
    result.add(element)
    if not empty:
      if p.stack.len >= MaxXmlDepth: invalid("XML nesting exceeds limit")
      p.stack.add(Frame(name: element.name, identity: element.identity,
        children: initTable[string, int]()))
  if p.stack.len != 1 or (mode == svgDocument and p.roots != 1):
    invalid("incomplete XML document")
