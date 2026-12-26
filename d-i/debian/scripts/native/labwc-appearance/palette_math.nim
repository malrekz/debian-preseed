## Deterministic palette arithmetic shared by desktop-theme and component renderers.
## Component presets are the exact catalog roles, independent of desktop mode.
import std/[math, tables]
import bounded_json, catalog_data

type ColorMode* = enum darkMode, lightMode
const ModeNames*: array[ColorMode, string] = ["dark", "light"]

proc modeFromName*(value: string): ColorMode =
  case value
  of "dark": darkMode
  of "light": lightMode
  else: invalid("unknown appearance mode")

proc channels*(value: Rgb): array[3, int] =
  let raw = string(value)
  if raw.len != 7 or raw[0] != '#': invalid("invalid RGB value")
  for i in 0 ..< 3:
    var n = 0
    for ch in raw[1 + i * 2 .. 2 + i * 2]:
      case ch
      of '0'..'9': n = 16 * n + ord(ch) - ord('0')
      of 'a'..'f': n = 16 * n + ord(ch) - ord('a') + 10
      else: invalid("invalid RGB channel")
    result[i] = n

proc rgbText*(value: array[3, int]): Rgb =
  const digits = "0123456789abcdef"
  var text = newString(7)
  text[0] = '#'
  for i, channel in value:
    if channel < 0 or channel > 255: invalid("RGB channel outside range")
    text[1 + 2 * i] = digits[channel shr 4]
    text[2 + 2 * i] = digits[channel and 15]
  Rgb(text)

proc bare*(color: Rgb): string =
  let raw = string(color)
  discard channels(color)
  raw[1 .. ^1]

proc roundEven(value: float64): int =
  # Python round() chooses the even integer at exact half ties. Keep the
  # reference operation order; do not use fast-math or fused multiply-add.
  let low = int(floor(value))
  let fraction = value - float64(low)
  if fraction > 0.5 or (fraction == 0.5 and (low and 1) != 0): low + 1
  else: low

proc mix*(first, second: Rgb; fraction: float64): Rgb =
  if classify(fraction) in {fcNan, fcInf, fcNegInf} or
      fraction < 0 or fraction > 1: invalid("invalid color mix")
  let a = channels(first)
  let b = channels(second)
  var outColor: array[3, int]
  for i in 0 ..< 3:
    outColor[i] = roundEven(float64(a[i]) * (1.0 - fraction) + float64(b[i]) * fraction)
  rgbText(outColor)

proc luminance*(color: Rgb): float64 =
  const weights = [0.2126, 0.7152, 0.0722]
  for i, channel in channels(color):
    let v = float64(channel) / 255.0
    let linear = if v <= 0.04045: v / 12.92 else: pow((v + 0.055) / 1.055, 2.4)
    result += linear * weights[i]

proc contrast*(first, second: Rgb): float64 =
  let a = luminance(first)
  let b = luminance(second)
  (max(a, b) + 0.05) / (min(a, b) + 0.05)

proc readableText*(background: Rgb): Rgb =
  let dark = Rgb("#111111")
  let light = Rgb("#ffffff")
  if contrast(background, dark) >= contrast(background, light): dark else: light

proc profile*(catalog: Catalog; identity: string): Palette =
  if not catalog.profileIndex.hasKey(identity): invalid("unknown component profile")
  catalog.profiles[catalog.profileIndex[identity]]

proc desktopVariant*(catalog: Catalog; identity: string): ThemeVariant =
  if not catalog.variantIndex.hasKey(identity): invalid("unknown desktop theme variant")
  let location = catalog.variantIndex[identity]
  catalog.families[location.family].variants[location.variant]

proc nativePalette*(theme: ThemeVariant): Palette =
  result.identity = theme.identity
  let bg = theme.background
  let fg = theme.foreground
  let accent = theme.accent
  result.background = bg
  result.foreground = fg
  result.accent = accent
  result.waybarHoverAnimation = whaStatus
  result.roles[prSurface] = mix(bg, fg, 0.065)
  result.roles[prMuted] = mix(bg, fg, 0.67)
  result.roles[prBorder] = mix(bg, accent, 0.48)
  result.roles[prSelectionText] = readableText(accent)
  let base = if theme.dark:
               ["#e58c8c", "#92c995", "#dbbd7e", "#91b9e9", "#c7a0dd", "#7fcaca"]
             else:
               ["#a43745", "#376d3f", "#80600c", "#2e62a2", "#8046a0", "#196b70"]
  result.ansi[0] = mix(bg, fg, 0.18)
  for i, value in base: result.ansi[i + 1] = Rgb(value)
  result.ansi[4] = accent
  result.ansi[7] = fg
  result.ansi[8] = result.roles[prMuted]
  for i in 1 .. 6: result.ansi[8 + i] = mix(result.ansi[i], fg, 0.14)
  result.ansi[15] = fg
  result.roles[prSurfaceAlt] = mix(bg, fg, 0.10)
  result.roles[prHover] = mix(bg, accent, 0.16)
  result.roles[prPressed] = mix(bg, accent, 0.25)
  result.roles[prDisabled] = mix(bg, fg, 0.42)
  result.roles[prAccentHover] = mix(accent, fg, 0.18)
  result.roles[prAccentPressed] = mix(accent, bg, 0.16)
  result.roles[prGlow] = mix(accent, fg, 0.10)
  result.roles[prShadow] = mix(bg, Rgb("#000000"), 0.40)
  result.roles[prSuccess] = result.ansi[2]
  result.roles[prWarning] = result.ansi[3]
  result.roles[prError] = result.ansi[1]

proc qtPalette*(p: Palette; qt6 = true): string =
  ## Qt ARGB, not CSS RGBA. Qt5 excludes the Qt6 Accent role.
  let r = p.roles
  let colors = [p.foreground, r[prSurface], p.foreground, r[prMuted],
    r[prBorder], r[prBorder], p.foreground, r[prSelectionText],
    p.foreground, p.background, p.background, p.background, p.accent,
    r[prSelectionText], p.accent, p.ansi[5], r[prSurface], p.background,
    r[prSurface], p.foreground, r[prMuted], p.accent]
  result = "[ColorScheme]\n"
  let count = if qt6: 22 else: 21
  for group in ["active_colors", "inactive_colors", "disabled_colors"]:
    result.add(group & "=")
    for i in 0 ..< count:
      if i > 0: result.add(", ")
      let color = if group == "disabled_colors" and i in [0, 6, 8, 19]:
                    r[prMuted] else: colors[i]
      result.add("#ff" & bare(color))
    result.add('\n')
