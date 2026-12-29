## Structural preset stylesheet rendering, independent of GTK and processes.
## All edits are exact literal-color spans. The owned hover block is rebuilt
## once, after normal declarations, never accumulated across repeated Apply.
import std/[options, strutils, tables, sets]
import bounded_json, catalog_data, palette_math, registry, cssfile, css_colors, spanedit

type
  State = enum selectedState, hoveredState, focusedState, pressedState,
    alertState, warningState, successState, disabledState, minimizedState
  SelectorGroup = object
    text, target: string
    all, final: set[State]
  SelectorInfo = seq[SelectorGroup]
  RuleInfo = object
    hasBackground: bool
    gradient: string
    selector: string
    keyframe: bool
  ColorInventory = object
    decl: Declaration
    colors: seq[CssColor]

const
  GlowStart* = "/* labwc-appearance: hover glow begin */"
  GlowEnd* = "/* labwc-appearance: hover glow end */"
  MaxStateSelectors = 1024
  NameChars = {'a'..'z', 'A'..'Z', '0'..'9', '-', '_'}
  NameStart = {'a'..'z', 'A'..'Z', '_', '-'}
  Interactive = {selectedState, hoveredState, focusedState, pressedState}
  BackgroundProperties = ["background", "background-color", "background-image"]
  WaybarAnimations = ["none", "waybar-status-outline-cycle",
    "waybar-button-outline-cycle", "waybar-clock-outline-cycle",
    "waybar-active-outline-cycle"]
  WaybarActiveStyles = [
    "waybar/style/menu.css", "waybar/style/workspaces.css",
    "waybar/style/taskview.css", "waybar/style/apps.css",
    "waybar/style/system.css"]
  WaybarStatusStyles = [
    "waybar/style/audio.css", "waybar/style/brightness.css",
    "waybar/style/battery.css", "waybar/style/storage.css",
    "waybar/style/cpu.css", "waybar/style/memory.css"]

proc animationColors*(p: Palette): array[4, Rgb] =
  ## Four distinct harmonic palette hues for rotating 4-edge Waybar outlines.
  let r = p.roles
  [r[prError], r[prGlow], r[prWarning], p.ansi[5]]

proc activeAnimationColors*(p: Palette): array[4, Rgb] =
  ## Four distinct harmonic palette hues for custom active Waybar outlines.
  let r = p.roles
  [p.accent, r[prAccentHover], r[prSuccess], p.ansi[6]]

func matchTrimmed(s: string; lo, hi: int; lit: static string): bool {.inline.} =
  if hi - lo + 1 != lit.len: return false
  for i in 0 ..< lit.len:
    if s[lo + i] != lit[i]: return false
  true

proc keyframeOffset(selector: string): int =
  result = -1
  var lo = 0
  var hi = selector.len - 1
  while lo <= hi and selector[lo] in {' ', '\t', '\v', '\r', '\n', '\f'}: inc lo
  while hi >= lo and selector[hi] in {' ', '\t', '\v', '\r', '\n', '\f'}: dec hi
  if lo > hi: return
  if matchTrimmed(selector, lo, hi, "0%") or matchTrimmed(selector, lo, hi, "from") or
     matchTrimmed(selector, lo, hi, "100%") or matchTrimmed(selector, lo, hi, "to"):
    result = 0
  elif matchTrimmed(selector, lo, hi, "25%"): result = 1
  elif matchTrimmed(selector, lo, hi, "50%"): result = 2
  elif matchTrimmed(selector, lo, hi, "75%"): result = 3

proc waybarTargetAnimation*(target: TargetId; mode: WaybarHoverAnimation): string =
  let path = Targets[target].path
  if not path.startsWith("waybar/style/"): return ""
  if path == "waybar/style/clock.css":
    return if mode in {whaStatus, whaAll}: "waybar-clock-outline-cycle" else: "none"
  if path in WaybarStatusStyles:
    return if mode in {whaStatus, whaAll}: "waybar-status-outline-cycle" else: "none"
  if mode == whaAll: "waybar-button-outline-cycle" else: "none"

proc waybarTargetActiveAnimation*(target: TargetId; mode: WaybarHoverAnimation): string =
  let path = Targets[target].path
  if path notin WaybarActiveStyles: return ""
  if mode != whaAll: return "none"
  "waybar-active-outline-cycle"

proc isActiveAnimationRule(groups: SelectorInfo): bool =
  ## Hover animation selectors carry :hover or :active on every group;
  ## active-state animation selectors (.active / .expanded) have a group
  ## without pointer hover/press states so active and hover toggles stay distinct.
  for group in groups:
    if (group.all * {hoveredState, pressedState}) == {}:
      return true
  false

proc skipString(raw: string; cursor: var int) =
  let quote = raw[cursor]
  inc cursor
  while cursor < raw.len:
    let ch = raw[cursor]
    inc cursor
    if ch == '\\':
      if cursor >= raw.len: invalid("truncated selector escape")
      inc cursor
    elif ch == quote: return
  invalid("unterminated selector string")

proc skipGroup(raw: string; cursor: var int) =
  var stack: seq[char]
  stack.add(if raw[cursor] == '(': ')' else: ']')
  inc cursor
  while cursor < raw.len:
    let ch = raw[cursor]
    if ch in {'"', '\''}:
      skipString(raw, cursor)
      continue
    if ch == '\\':
      cursor += 2
      continue
    if ch in {'(', '['}:
      if stack.len >= 32: invalid("selector nesting limit")
      stack.add(if ch == '(': ')' else: ']')
    elif ch in {')', ']'}:
      if stack.len == 0 or stack[^1] != ch: invalid("unbalanced selector")
      discard stack.pop()
      inc cursor
      if stack.len == 0: return
      continue
    inc cursor
  invalid("unterminated selector group")

proc statesLower(name: string; pseudo: bool): set[State] =
  result = {}
  case name
  of "active":
    result = if pseudo: {selectedState, pressedState} else: {selectedState}
  of "expanded", "checked", "selected", "suggested-action": result = {selectedState}
  of "hover": result = {hoveredState}
  of "focus", "focus-visible", "focus-within": result = {focusedState}
  of "critical", "urgent", "error", "shutdown", "recording": result = {alertState}
  of "warning", "reboot", "disconnected": result = {warningState}
  of "success", "connected", "charging": result = {successState}
  of "disabled", "hidden", "off", "unavailable", "no-controller", "muted": result = {disabledState}
  of "minimized": result = {minimizedState}
  else: discard

proc states(name: string; pseudo: bool): set[State] =
  result = {}
  if name.len < 3 or name.len > 16: return
  for ch in name:
    if ch in 'A'..'Z':
      return statesLower(name.toLowerAscii(), pseudo)
  result = statesLower(name, pseudo)

proc parseGroup(text: string): SelectorGroup =
  result.text = text.strip()
  if result.text.len == 0: invalid("empty CSS selector")
  var cursor = 0
  var newCompound = true
  while cursor < result.text.len:
    let ch = result.text[cursor]
    if ch in SpaceChars or ch in {'>', '+', '~'}:
      newCompound = true
      inc cursor
      continue
    if newCompound:
      result.final = {}
      result.target = ""
      if ch == '*': result.target = "*"
      elif ch in NameStart:
        var stop = cursor + 1
        while stop < result.text.len and result.text[stop] in NameChars: inc stop
        result.target = result.text[cursor ..< stop].toLowerAscii()
        if result.target == "selection": result.final.incl(selectedState)
      newCompound = false
    if ch in {'(', '['}:
      skipGroup(result.text, cursor)
    elif ch in {'"', '\''}:
      skipString(result.text, cursor)
    elif ch == '\\':
      invalid("escaped CSS selector is not supported by preset state recognition")
    elif ch in {'.', ':'}:
      inc cursor
      let first = cursor
      while cursor < result.text.len and result.text[cursor] in NameChars: inc cursor
      if cursor > first:
        # Functional pseudos such as :not() do not imply their inner states.
        let wordLen = cursor - first
        if wordLen >= 3 and wordLen <= 16 and
            (cursor >= result.text.len or result.text[cursor] != '('):
          let word = result.text[first ..< cursor]
          result.final = result.final + states(word, ch == ':')
    else:
      inc cursor
    result.all = result.all + result.final

proc selectorInfo(selector: string): SelectorInfo =
  var cursor, first = 0
  while cursor < selector.len:
    case selector[cursor]
    of '(', '[': skipGroup(selector, cursor)
    of '"', '\'': skipString(selector, cursor)
    of '\\': invalid("escaped CSS selector is not supported by preset state recognition")
    of ',':
      result.add(parseGroup(selector[first ..< cursor]))
      inc cursor
      first = cursor
    else: inc cursor
  result.add(parseGroup(selector[first ..< selector.len]))
  if result.len > 256: invalid("CSS selector group count exceeds limit")

proc every(groups: SelectorInfo; state: State): bool =
  for group in groups:
    if state notin group.all: return false
  true

proc everyTarget(groups: SelectorInfo; names: openArray[string]): bool =
  for group in groups:
    if group.target notin names: return false
  true

proc role(groups: SelectorInfo; prop: string; p: Palette;
          background = false; tone = 0): Rgb =
  let r = p.roles
  let selected = every(groups, selectedState)
  let hovered = every(groups, hoveredState)
  let focused = every(groups, focusedState)
  let pressed = every(groups, pressedState)
  let alert = every(groups, alertState)
  let warning = every(groups, warningState)
  let success = every(groups, successState)
  let disabled = every(groups, disabledState)
  let highlight = if alert: r[prError] elif warning: r[prWarning]
                  elif success: r[prSuccess] elif pressed: r[prAccentPressed]
                  elif selected and hovered: r[prAccentHover] else: p.accent
  if "shadow" in prop:
    if (alert or warning or success) and (selected or hovered or focused): return highlight
    return if selected or hovered or focused: r[prGlow] else: r[prShadow]
  if "border" in prop or "outline" in prop:
    if disabled: return r[prSurfaceAlt]
    if selected or alert or warning or success: return highlight
    return if focused: r[prGlow] elif hovered: r[prAccentHover] else: r[prBorder]
  if prop in ["color", "fill", "stroke", "caret-color"]:
    if disabled: return r[prDisabled]
    if selected: return readableText(highlight)
    if alert or warning or success:
      return if background: readableText(highlight) else: highlight
    if every(groups, minimizedState): return r[prMuted]
    return p.foreground
  let index = min(tone, 2)
  if disabled: return r[prSurface]
  if selected or alert or warning or success:
    if alert or warning or success: return highlight
    let shades = if pressed: [r[prAccentPressed], p.accent, r[prAccentHover]]
                 elif hovered: [r[prAccentHover], r[prGlow], p.accent]
                 else: [p.accent, r[prAccentHover], r[prGlow]]
    return shades[index]
  if focused or hovered: return [r[prHover], r[prPressed], r[prSurfaceAlt]][index]
  if everyTarget(groups, ["*", "window", "entry", "textview"]):
    return [p.background, r[prSurface], r[prSurfaceAlt]][index]
  if everyTarget(groups, ["menu", "tooltip"]):
    return [r[prSurfaceAlt], r[prSurface], p.background][index]
  [r[prSurface], r[prSurfaceAlt], r[prHover]][index]

proc ownsColorProperty(prop: string): bool =
  prop in ["color", "background", "background-color", "background-image", "border",
    "border-color", "outline", "outline-color", "box-shadow", "text-shadow",
    "caret-color", "fill", "stroke"] or prop.startsWith("border-")

proc withoutGlow(raw: string): string =
  let starts = raw.count(GlowStart)
  let ends = raw.count(GlowEnd)
  if starts == 0 and ends == 0: return raw
  if starts != 1 or ends != 1: invalid("ambiguous managed hover block")
  let first = raw.find(GlowStart)
  let stop = raw.find(GlowEnd)
  if stop <= first: invalid("invalid managed hover block")
  var finish = stop + GlowEnd.len
  if finish < raw.len and raw[finish] == '\r': inc finish
  if finish < raw.len and raw[finish] == '\n': inc finish
  raw[0 ..< first] & raw[finish ..< raw.len]

proc replacement(color: Rgb; token: CssColor): string =
  if token.alpha >= 1: return string(color)
  let rgb = channels(color)
  "rgba(" & $rgb[0] & ", " & $rgb[1] & ", " & $rgb[2] & ", " & token.alphaText & ")"

proc inventory(doc: CssDocument; raw: string): seq[ColorInventory] =
  var total = 0
  for declaration in cssDeclarations(doc):
    if not ownsColorProperty(declaration.property): continue
    let colors = literalColors(raw, declaration.value)
    if colors.len == 0: continue
    total += colors.len
    if total > MaxDocumentEntries: invalid("stylesheet color inventory exceeds limit")
    result.add(ColorInventory(decl: declaration, colors: colors))

proc gradientText(raw: string): bool =
  # A single complete gradient expression. The CSS declaration parser
  # already verified balanced parentheses; exclude multiple backgrounds.
  let value = raw.strip()
  if not (value.startsWith("linear-gradient(") or value.startsWith("radial-gradient(")):
    return false
  var cursor = value.find('(')
  skipGroup(value, cursor)
  cursor == value.len

proc ruleInventory(doc: CssDocument; raw: string;
                   colors: seq[ColorInventory]): OrderedTable[int, RuleInfo] =
  result = initOrderedTable[int, RuleInfo]()
  for declaration in cssDeclarations(doc):
    let id = declaration.ruleIndex
    if not result.hasKey(id):
      result[id] = RuleInfo(selector: declaration.selector, keyframe: declaration.keyframe)
    if declaration.property in ["background", "background-image"]:
      let value = slice(raw, declaration.value)
      if gradientText(value): result[id].gradient = value
  for entry in colors:
    if entry.decl.property notin BackgroundProperties: continue
    for token in entry.colors:
      if token.alpha > 0: result[entry.decl.ruleIndex].hasBackground = true

proc recolorGradient(raw: string; info: SelectorInfo; p: Palette): string =
  var edits: seq[ByteEdit]
  for i, token in literalColors(raw, (0, raw.len)):
    if token.alpha > 0:
      edits.add(ByteEdit(span: token.span,
        value: replacement(role(info, "background-image", p, tone = i), token)))
  applyEdits(raw, edits).after

proc hoverBlock(doc: CssDocument; raw: string; p: Palette): string =
  let rules = ruleInventory(doc, raw, @[])
  var seen = initHashSet[string]()
  var selectors: seq[string]
  var generated: seq[tuple[name, source: string]]
  var gradients = initTable[string, string]()
  for rule in rules.values:
    if rule.keyframe: continue
    for group in selectorInfo(rule.selector):
      if (group.final * Interactive) == {} or disabledState in group.final: continue
      if group.text notin seen:
        if seen.len >= MaxStateSelectors: invalid("interactive selector limit")
        seen.incl(group.text)
        selectors.add(group.text)
        if selectedState in group.final and (group.final * {hoveredState, pressedState}) == {}:
          generated.add((group.text & ":hover", group.text))
          generated.add((group.text & ":active", group.text))
      if rule.gradient.len > 0: gradients[group.text] = rule.gradient
  for extra in generated:
    if extra.name notin seen:
      if seen.len >= MaxStateSelectors: invalid("interactive selector limit")
      seen.incl(extra.name)
      selectors.add(extra.name)
      if gradients.hasKey(extra.source): gradients[extra.name] = gradients[extra.source]
  if selectors.len == 0: return ""
  result = GlowStart & "\n"
  for selector in selectors:
    let info = selectorInfo(selector)
    let glow = channels(role(info, "box-shadow", p))
    let outline = string(role(info, "border-color", p))
    let bg = string(role(info, "background-color", p))
    let fg = string(role(info, "color", p, background = true))
    result.add(selector & ":not(:disabled) { background-color: " & bg & "; color: " & fg)
    if gradients.hasKey(selector):
      result.add("; background-image: " & recolorGradient(gradients[selector], info, p))
    result.add("; border-color: " & outline & "; box-shadow: 0 0 0 1px " & outline &
      ", inset 0 0 8px 1px rgba(" & $glow[0] & ", " & $glow[1] & ", " & $glow[2] & ", 0.38); }\n")
    if result.len > MaxDocumentBytes: invalid("hover block exceeds size limit")
  result.add(GlowEnd & "\n")

proc renderPaletteCss*(target: TargetId; raw, baseline: string;
                       palette: Option[Palette]; glow: bool): string =
  documentInput(raw)
  documentInput(baseline)
  let source = withoutGlow(raw)
  let original = withoutGlow(baseline)
  let doc = parseCss(target, source)
  let colors = inventory(doc, source)
  var edits: seq[ByteEdit]
  if palette.isNone:
    # Pair exact selector/keyframe path, property, occurrence and token
    # inventory. Do not copy the last reference color to unrelated new
    # tokens or silently use a nearest line when the shape diverged.
    let baselineDoc = parseCss(target, original)
    var references = initTable[string, seq[seq[string]]]()
    for entry in inventory(baselineDoc, original):
      var values: seq[string]
      for token in entry.colors: values.add(slice(original, token.span))
      references.mgetOrPut(entry.decl.identity, @[]).add(values)
    var seen = initTable[string, int]()
    var counts = initTable[string, int]()
    for entry in colors:
      if references.hasKey(entry.decl.identity):
        counts[entry.decl.identity] = counts.getOrDefault(entry.decl.identity) + 1
    for entry in colors:
      let identity = entry.decl.identity
      if not references.hasKey(identity): continue
      if counts[identity] != references[identity].len:
        invalid("ambiguous stylesheet reset occurrence")
      let index = seen.getOrDefault(identity)
      seen[identity] = index + 1
      let values = references[identity][index]
      if values.len != entry.colors.len: invalid("stylesheet reset color shape changed")
      for i, token in entry.colors:
        if slice(source, token.span) != values[i]:
          edits.add(ByteEdit(span: token.span, value: values[i]))
    var animReferences = initTable[string, seq[string]]()
    for decl in cssDeclarations(baselineDoc):
      if decl.property == "animation-name":
        animReferences.mgetOrPut(decl.identity, @[]).add(slice(original, decl.value))
    var animSeen = initTable[string, int]()
    var animCounts = initTable[string, int]()
    for decl in cssDeclarations(doc):
      if decl.property == "animation-name" and animReferences.hasKey(decl.identity):
        animCounts[decl.identity] = animCounts.getOrDefault(decl.identity) + 1
    for decl in cssDeclarations(doc):
      if decl.property != "animation-name" or not animReferences.hasKey(decl.identity):
        continue
      if animCounts[decl.identity] != animReferences[decl.identity].len:
        invalid("ambiguous stylesheet reset animation occurrence")
      let index = animSeen.getOrDefault(decl.identity)
      animSeen[decl.identity] = index + 1
      let expected = animReferences[decl.identity][index]
      if slice(source, decl.value) != expected:
        edits.add(ByteEdit(span: decl.value, value: expected))
  else:
    let p = palette.get()
    let rules = ruleInventory(doc, source, colors)
    let anim = animationColors(p)
    let activeAnim = activeAnimationColors(p)
    var selectors = initTable[string, SelectorInfo]()
    for entry in colors:
      if entry.decl.keyframe and entry.decl.property == "box-shadow":
        let offset = keyframeOffset(entry.decl.selector)
        if offset >= 0:
          let shades = if "-active-outline-cycle" in entry.decl.identity:
                         activeAnim else: anim
          for i, token in entry.colors:
            if token.alpha == 0: continue
            let shade = if i < 4: shades[(offset + i) mod 4] else: p.roles[prGlow]
            let value = replacement(shade, token)
            if slice(source, token.span) != value:
              edits.add(ByteEdit(span: token.span, value: value))
          continue
      if not selectors.hasKey(entry.decl.selector):
        selectors[entry.decl.selector] = selectorInfo(entry.decl.selector)
      let info = selectors[entry.decl.selector]
      let background = rules[entry.decl.ruleIndex].hasBackground
      for i, token in entry.colors:
        if token.alpha == 0: continue
        let value = replacement(role(info, entry.decl.property, p, background, i), token)
        if slice(source, token.span) != value:
          edits.add(ByteEdit(span: token.span, value: value))
    let hoverAnim = waybarTargetAnimation(target, p.waybarHoverAnimation)
    let activeTargetAnim = waybarTargetActiveAnimation(target, p.waybarHoverAnimation)
    if hoverAnim.len > 0:
      for decl in cssDeclarations(doc):
        if decl.property != "animation-name" or decl.hasComment: continue
        let current = slice(source, decl.value)
        if current notin WaybarAnimations: continue
        if not selectors.hasKey(decl.selector):
          selectors[decl.selector] = selectorInfo(decl.selector)
        let wanted = if isActiveAnimationRule(selectors[decl.selector]):
                       activeTargetAnim else: hoverAnim
        if wanted.len > 0 and current != wanted:
          edits.add(ByteEdit(span: decl.value, value: wanted))
  result = applyEdits(source, edits).after
  let candidate = parseCss(target, result)
  if palette.isSome and glow:
    let extra = hoverBlock(candidate, result, palette.get())
    if extra.len > 0:
      if result.len > 0 and result[^1] != '\n': result.add('\n')
      if extra.len > MaxDocumentBytes - result.len: invalid("complete stylesheet exceeds limit")
      result.add(extra)
      discard parseCss(target, result)
