## Pure wallpaper identity and CSS publication plan. No image decoder
## executes at privilege; the existing contract admits only PNG/JPEG magic.
import std/[options, strutils, tables]
import bounded_json, registry, cssfile, spanedit, sha256_identity

const
  MaxWallpaperBytes* = 32 * 1024 * 1024
  WallpaperPrefix* = "waypaper-wallpaper-"

proc imageSuffix*(data: string): string =
  if data.len < 8 or data.len > MaxWallpaperBytes:
    invalid("wallpaper image exceeds size contract")
  if data.startsWith("\x89PNG\r\n\x1a\n"): return "png"
  if data.startsWith("\xff\xd8\xff"): return "jpg"
  invalid("wallpaper must be PNG or JPEG")

proc assetName*(name: string): bool =
  result = false
  if name.len != WallpaperPrefix.len + 64 + 4 or
      not name.startsWith(WallpaperPrefix) or not (name.endsWith(".png") or name.endsWith(".jpg")):
    return false
  for i in WallpaperPrefix.len ..< WallpaperPrefix.len + 64:
    if name[i] notin {'0'..'9', 'a'..'f'}: return false
  result = true

proc wallpaperName*(data: string): string =
  result = ""
  let suffix = imageSuffix(data)
  result = WallpaperPrefix & sha256Hex(data) & "." & suffix

proc greeterTarget(): TargetId =
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].path == "/etc/greetd/gtkgreet.css": return id
  invalid("missing greeter wallpaper CSS target")

proc assetUrl(root, name: string): string =
  if not assetName(name) or root.len < 2 or root[0] != '/' or root.endsWith("/"):
    invalid("invalid managed wallpaper identity")
  for part in root[1 .. ^1].split('/'):
    if part in ["", ".", ".."]: invalid("invalid greeter configuration root")
    for ch in part:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.'}:
        invalid("invalid greeter configuration root")
  "url(\"file://" & root & "/" & name & "\")"

proc currentWallpaper*(raw, root: string): Option[string] =
  let doc = parseCss(greeterTarget(), raw)
  let prefix = "url(\"file://" & root & "/"
  for declaration in cssDeclarations(doc):
    if declaration.keyframe or declaration.selector != "window": continue
    if declaration.property == "background":
      result = none(string) # A later shorthand supersedes prior image.
    elif declaration.property == "background-image":
      let value = slice(raw, declaration.value)
      result = none(string)
      if value.startsWith(prefix) and value.endsWith("\")"):
        let name = value[prefix.len ..< value.len-2]
        if assetName(name) and value == assetUrl(root, name): result = some(name)

proc renderWallpaper*(raw, root, name: string): string =
  let url = assetUrl(root, name)
  let doc = parseCss(greeterTarget(), raw)
  var rules = initTable[int, seq[Declaration]]()
  for declaration in cssDeclarations(doc):
    if not declaration.keyframe and declaration.selector == "window":
      rules.mgetOrPut(declaration.ruleIndex, @[]).add(declaration)
  var edits: seq[ByteEdit]
  var found = false
  for rule in cssRules(doc):
    if rule.keyframe or rule.selector != "window": continue
    found = true
    let declarations = rules.getOrDefault(rule.ruleIndex)
    var owned: seq[Declaration]
    var lastShorthand = -1
    var lastRetained = -1
    for i, declaration in declarations:
      if declaration.property == "background-image": owned.add(declaration)
      else:
        lastRetained = i
        if declaration.property == "background": lastShorthand = i
    if owned.len == 1 and
        (lastShorthand < 0 or owned[0].span.first > declarations[lastShorthand].span.first):
      # An already-last image can be changed without moving it or adding
      # whitespace, making repeated identical requests byte-exact no-ops.
      if owned[0].hasComment: invalid("unsupported comment in managed wallpaper image")
      if slice(raw, owned[0].value) != url:
        edits.add(ByteEdit(span: owned[0].value, value: url))
    else:
      for declaration in owned:
        edits.add(ByteEdit(span: declaration.span, value: ""))
      let separator = if lastRetained >= 0 and not declarations[lastRetained].semicolon:
                        ";" else: ""
      edits.add(ByteEdit(span: (rule.closing, rule.closing + 1),
        value: separator & "\n  background-image: " & url & ";\n}"))
  result = applyEdits(raw, edits).after
  if not found:
    if result.len > 0 and result[^1] != '\n': result.add('\n')
    result.add("\nwindow { background-image: " & url & "; }\n")
    documentInput(result)
  let candidate = parseCss(greeterTarget(), result)
  var byRule = initTable[int, string]()
  for declaration in cssDeclarations(candidate):
    if declaration.keyframe or declaration.selector != "window": continue
    if declaration.property == "background": byRule[declaration.ruleIndex] = ""
    if declaration.property == "background-image":
      byRule[declaration.ruleIndex] = slice(result, declaration.value)
  for rule in cssRules(candidate):
    if not rule.keyframe and rule.selector == "window" and
        byRule.getOrDefault(rule.ruleIndex) != url:
      invalid("wallpaper CSS failed structural readback")
