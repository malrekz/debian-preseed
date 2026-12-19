## Bounded lexical CSS literal-color discovery for the preset renderer.
## The per-field grammar remains separate. Only literal tokens are replaced;
## strings, URLs, -gtk-recolor and symbolic @colors are never rewritten.
import std/[math, strutils]
import bounded_json, spanedit

type CssColor* = object
  span*: ByteSpan
  alpha*: float64
  alphaText*: string

const
  Hex = {'0'..'9', 'a'..'f', 'A'..'F'}
  Ident = {'a'..'z', 'A'..'Z', '0'..'9', '-', '_'}
  AlphaNames = " aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen "
  MaxColorsPerValue = 256

proc prefix(raw: string; pos: int; value: string): bool =
  pos >= 0 and pos <= raw.len and value.len <= raw.len - pos and
    raw[pos ..< pos + value.len] == value

proc skipQuoted(raw: string; pos: var int; finish: int) =
  let quote = raw[pos]
  inc pos
  while pos < finish:
    let ch = raw[pos]
    inc pos
    if ch == '\\':
      if pos == finish: invalid("truncated CSS string escape")
      inc pos
    elif ch == quote: return
  invalid("unterminated CSS string")

proc skipComment(raw: string; pos: var int; finish: int) =
  let stop = raw.find("*/", pos + 2)
  if stop < 0 or stop + 2 > finish: invalid("unterminated CSS comment")
  pos = stop + 2

proc functionEnd(raw: string; opening, finish: int): int =
  var cursor = opening + 1
  var depth = 1
  while cursor < finish:
    let ch = raw[cursor]
    if ch in {'"', '\''}:
      skipQuoted(raw, cursor, finish)
      continue
    if prefix(raw, cursor, "/*"):
      skipComment(raw, cursor, finish)
      continue
    if ch == '\\':
      cursor += 2
      continue
    if ch == '(':
      inc depth
      if depth > 32: invalid("CSS function depth limit")
    elif ch == ')':
      dec depth
      if depth == 0: return cursor
    inc cursor
  invalid("unterminated CSS function")

proc number(value: string; percentage: bool): float64 =
  var raw = value.strip()
  if raw.len == 0: invalid("missing CSS numeric color component")
  if percentage:
    if raw[^1] != '%': invalid("invalid CSS color percentage")
    raw.setLen(raw.len - 1)
  if raw.len < 1 or raw.len > 64: invalid("invalid CSS numeric color length")
  for ch in raw:
    if ch notin {'0'..'9', '+', '-', '.', 'e', 'E'}:
      invalid("invalid CSS numeric color")
  try:
    result = parseFloat(raw)
  except ValueError: invalid("invalid CSS numeric color")
  if classify(result) in {fcNan, fcInf, fcNegInf}: invalid("nonfinite CSS color component")

proc functionalColor(raw: string; span: ByteSpan; name: string;
                     opening, closing: int): CssColor =
  result = CssColor(span: span, alpha: 1.0, alphaText: "1")
  let parts = raw[opening + 1 ..< closing].split(',')
  let alpha = name in ["rgba", "hsla"]
  if parts.len != (if alpha: 4 else: 3):
    invalid("unsupported CSS literal color syntax")
  if name in ["rgb", "rgba"]:
    let percentage = parts[0].strip().endsWith("%")
    for i in 0 ..< 3: discard number(parts[i], percentage)
  else:
    discard number(parts[0], false)
    discard number(parts[1], true)
    discard number(parts[2], true)
  if alpha:
    let value = parts[3].strip()
    let percent = value.endsWith("%")
    result.alpha = clamp(number(value, percent) / (if percent: 100.0 else: 1.0), 0.0, 1.0)
    if not percent:
      result.alphaText = value
    else:
      result.alphaText = formatFloat(result.alpha, ffDecimal, 12)

proc addColor(output: var seq[CssColor]; value: CssColor) =
  if output.len >= MaxColorsPerValue: invalid("CSS literal color count exceeds limit")
  output.add(value)

proc scan(raw: string; bounds: ByteSpan; depth: int; output: var seq[CssColor]) =
  if depth > 32: invalid("CSS literal color depth limit")
  var cursor = bounds.first
  while cursor < bounds.last:
    let start = cursor
    let ch = raw[cursor]
    if ch in {'"', '\''}:
      skipQuoted(raw, cursor, bounds.last)
    elif prefix(raw, cursor, "/*"):
      skipComment(raw, cursor, bounds.last)
    elif ch == '\\':
      # Escaped identifiers have consumer-defined meaning. Refuse rather
      # than accidentally treat their suffix as an ordinary named color.
      invalid("escaped identifier in managed CSS color expression")
    elif ch in {'#', '@'}:
      inc cursor
      while cursor < bounds.last and raw[cursor] in Ident: inc cursor
      if ch == '#':
        let size = cursor - start - 1
        var valid = size in [3, 6, 9, 12]
        for i in start + 1 ..< cursor:
          if raw[i] notin Hex: valid = false
        if valid: output.addColor(CssColor(span: (start, cursor), alpha: 1.0, alphaText: "1"))
    elif ch in Ident:
      inc cursor
      while cursor < bounds.last and raw[cursor] in Ident: inc cursor
      let name = raw[start ..< cursor].toLowerAscii()
      if cursor < bounds.last and raw[cursor] == '(':
        let close = functionEnd(raw, cursor, bounds.last)
        if name in ["rgb", "rgba", "hsl", "hsla"]:
          output.addColor(functionalColor(raw, (start, close + 1), name, cursor, close))
        elif name notin ["url", "-gtk-recolor", "var"]:
          scan(raw, (cursor + 1, close), depth + 1, output)
        cursor = close + 1
      elif name == "transparent":
        output.addColor(CssColor(span: (start, cursor), alpha: 0.0, alphaText: "0"))
      elif (" " & name & " ") in AlphaNames:
        output.addColor(CssColor(span: (start, cursor), alpha: 1.0, alphaText: "1"))
    else: inc cursor

proc literalColors*(raw: string; bounds: ByteSpan): seq[CssColor] =
  if not validSpan(raw, bounds) or bounds.last - bounds.first > 32768:
    invalid("CSS color expression exceeds span limit")
  scan(raw, bounds, 0, result)
