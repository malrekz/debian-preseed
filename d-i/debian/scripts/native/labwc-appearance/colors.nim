## Lexical native-color grammar admission. Semantic consumer-parser checks
## remain a distinct acceptance gate; expressions are never evaluated here.
import std/[strutils]

type
  Grammar* = enum
    gGtk3, gGtk4, gPango, gQt, gMako, gMakoProgress, gFuzzel, gFoot,
    gKitty, gSwaylockRgb, gSwaylockRgba, gAlpha, gDecimal, gLabwcMenu,
    gGtk3StatusAnim, gGtk3ButtonAnim, gGtk3ClockAnim, gGtk3ActiveAnim
  FieldKind* = enum
    fkHash6, fkHash8, fkHex6, fkHex8, fkSwaylockRgb, fkSwaylockRgba,
    fkRgba, fkAlpha, fkDecimal, fkTextColor, fkMakoProgress, fkAnimation

const
  MaxValueBytes* = 2048
  GrammarNames*: array[Grammar, string] = [
    "gtk3-css-color", "gtk4-css-color", "pango-color", "qt-color",
    "mako-color", "mako-progress", "fuzzel-rgba", "foot-rgb", "kitty-color",
    "swaylock-rgb", "swaylock-rgba", "alpha", "decimal", "labwc-menu-rgb",
    "gtk3-status-animation", "gtk3-button-animation", "gtk3-clock-animation",
    "gtk3-active-animation"]
  FieldKindNames*: array[FieldKind, string] = [
    "hash6", "hash8", "hex6", "hex8", "swaylock-rgb", "swaylock-rgba",
    "rgba", "alpha", "decimal", "text-color", "mako-progress", "animation-toggle"]
  HexChars = {'0'..'9', 'a'..'f', 'A'..'F'}
  Letters = {'a'..'z', 'A'..'Z'}
  Digits = {'0'..'9'}

proc allows*(kind: FieldKind; grammar: Grammar): bool =
  case kind
  of fkHash6: grammar in {gLabwcMenu, gGtk3, gGtk4, gQt, gKitty, gPango}
  of fkHash8: grammar in {gQt, gMako}
  of fkHex6: grammar == gFoot
  of fkHex8: grammar == gFuzzel
  of fkSwaylockRgb: grammar == gSwaylockRgb
  of fkSwaylockRgba: grammar == gSwaylockRgba
  of fkRgba: grammar in {gGtk3, gGtk4}
  of fkAlpha: grammar == gAlpha
  of fkDecimal: grammar == gDecimal
  of fkTextColor: grammar == gGtk3
  of fkMakoProgress: grammar == gMakoProgress
  of fkAnimation:
    grammar in {gGtk3StatusAnim, gGtk3ButtonAnim, gGtk3ClockAnim,
                gGtk3ActiveAnim}

proc animationEnabledValue*(grammars: set[Grammar]): string =
  if gGtk3ClockAnim in grammars: "waybar-clock-outline-cycle"
  elif gGtk3StatusAnim in grammars:
    "waybar-status-outline-cycle"
  elif gGtk3ButtonAnim in grammars or gGtk3ActiveAnim in grammars:
    "waybar-button-outline-cycle"
  else: ""

proc animationCustomValue*(grammars: set[Grammar]): string =
  if gGtk3ActiveAnim in grammars: "waybar-active-outline-cycle"
  else: ""

proc animationHasCustomMode*(grammars: set[Grammar]): bool =
  gGtk3ActiveAnim in grammars

proc allDigits(value: string): bool =
  if value.len == 0: return false
  for ch in value:
    if ch notin Digits: return false
  return true

func hexLenMask(lengths: openArray[int]): uint32 {.compileTime.} =
  for n in lengths:
    result = result or (1'u32 shl n)

proc hexColor(value: string; hash: bool; mask: uint32): bool =
  let offset = if hash: 1 else: 0
  let digits = value.len - offset
  if digits <= 0 or digits > 31 or (mask and (1'u32 shl digits)) == 0'u32:
    return false
  if hash and value[0] != '#': return false
  for i in offset ..< value.len:
    if value[i] notin HexChars: return false
  return true

proc namedColor(value: string; transparent, currentColor: bool): bool =
  if value.len < 1 or value.len > 64 or value[0] notin Letters:
    return false
  if (not transparent and value == "transparent") or
      (not currentColor and value == "currentColor"):
    return false
  for ch in value:
    if ch notin Letters + Digits + {'_', '-'}: return false
  return true

proc unitNumber(value: string; allowOneFraction = false): bool =
  if value == "0" or value == "1": return true
  if value.len < 3 or value[1] != '.': return false
  if value[0] == '0': return allDigits(value[2 .. ^1])
  if allowOneFraction and value[0] == '1':
    for i in 2 ..< value.len:
      if value[i] != '0': return false
    return true
  return false

proc gtkExpression(value: string): bool =
  if value.len < 4 or value[^1] != ')': return false
  let opening = value.find('(')
  if opening < 1 or opening >= value.len - 2: return false
  let name = value[0 ..< opening].toLowerAscii()
  let simple = name in ["rgb", "rgba", "hsl", "hsla"]
  if not simple and name notin ["alpha", "mix", "shade", "lighter", "darker"]:
    return false
  var depth = 1
  for i in opening + 1 ..< value.len - 1:
    let ch = value[i]
    if ch in Letters + Digits + {'.', ',', '%', '+', '-', '/', ' '}:
      continue
    if simple: return false
    case ch
    of '#', '@': discard
    of '(':
      inc depth
      if depth > 16: return false
    of ')':
      dec depth
      if depth < 1: return false
    else: return false
  return depth == 1

proc gtkColor(value: string; grammar: Grammar): bool =
  if value[0] == '#':
    if grammar == gGtk3:
      return hexColor(value, true, static(hexLenMask([3, 6, 9, 12])))
    return hexColor(value, true, static(hexLenMask([3, 4, 6, 8, 9, 12, 16])))
  if value[0] == '@':
    return value.len > 1 and namedColor(value[1 .. ^1], true, true)
  return namedColor(value, true, true) or gtkExpression(value)

proc kittyColor(value: string): bool =
  let separator = value.find('@')
  var base = value
  if separator >= 0:
    if separator == 0 or separator == value.len - 1 or
        not unitNumber(value[separator + 1 .. ^1], true):
      return false
    base = value[0 ..< separator]
  if base[0] == '#':
    return hexColor(base, true, static(hexLenMask([3, 6, 9, 12])))
  if base.startsWith("rgb:") or base.startsWith("rgbi:"):
    let integer = base.startsWith("rgb:")
    let first = if integer: 4 else: 5
    if base.len <= first: return false
    let parts = base[first .. ^1].split('/')
    if parts.len != 3: return false
    for part in parts:
      if integer:
        if not hexColor(part, false, static(hexLenMask([1, 2, 3, 4]))): return false
      else:
        let dot = part.find('.')
        if dot < 0:
          if not allDigits(part): return false
        elif dot == 0 or dot == part.len - 1 or
            not allDigits(part[0 ..< dot]) or not allDigits(part[dot + 1 .. ^1]):
          return false
    return true
  # The legacy native grammar does not permit an alpha suffix on names.
  return separator < 0 and namedColor(base, true, false)

proc lexicallyValid*(grammar: Grammar; value: string): bool =
  if value.len < 1 or value.len > MaxValueBytes: return false
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: return false
  case grammar
  of gGtk3, gGtk4: gtkColor(value, grammar)
  of gPango: hexColor(value, true, static(hexLenMask([3, 6, 9, 12]))) or namedColor(value, false, false)
  of gQt: hexColor(value, true, static(hexLenMask([3, 6, 8, 9, 12]))) or namedColor(value, true, false)
  of gMako: hexColor(value, true, static(hexLenMask([6, 8])))
  of gMakoProgress:
    value.startsWith("over ") and value.len > 5 and hexColor(value[5 .. ^1], true, static(hexLenMask([6, 8])))
  of gFuzzel, gSwaylockRgba: hexColor(value, false, static(hexLenMask([8])))
  of gFoot, gSwaylockRgb: hexColor(value, false, static(hexLenMask([6])))
  of gKitty: kittyColor(value)
  of gAlpha, gDecimal: unitNumber(value)
  of gLabwcMenu: hexColor(value, true, static(hexLenMask([6])))
  of gGtk3StatusAnim: value in ["none", "waybar-status-outline-cycle"]
  of gGtk3ButtonAnim: value in ["none", "waybar-button-outline-cycle"]
  of gGtk3ClockAnim: value in ["none", "waybar-clock-outline-cycle"]
  of gGtk3ActiveAnim:
    value in ["none", "waybar-button-outline-cycle", "waybar-active-outline-cycle"]
