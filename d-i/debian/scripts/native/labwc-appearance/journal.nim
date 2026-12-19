## Strict current native transaction journal (schema 1).
## Parsing is strict, deterministic and bounded; no path in a journal grants
## authority beyond the existing fixed allowlist. No effects occur here.
import std/[algorithm, base64, json, options, strutils, tables]
import bounded_json, snapshot

type
  JournalScope* = enum accountFields, accountTheme, rootGreeter, rootWallpaper
  JournalPhase* = enum prepared, committed
  GreeterKind* = enum greeterTheme, greeterFields
  Settings* = object
    colorScheme*, gtkTheme*: string
  ImagePair* = object
    path*: string
    before*, after*: Option[string]
  Journal* = object
    scope*: JournalScope
    phase*: JournalPhase
    token*: string
    images*: seq[ImagePair]
    greeter*, dockRunning*, filesStarted*: bool
    oldSettings*, newSettings*: Option[Settings]
    caller*: uint32
    greeterKind*: GreeterKind

const
  UserLockPath* = ".local/state/labwc-appearance/appearance.lock"
  UserFieldsPath* = ".config/labwc/appearance-fields.pending.json"
  UserThemePath* = ".local/state/labwc-appearance/pending.json"
  UserStatePath* = ".local/state/labwc-appearance/state.json"
  RootLockPath* = "greeter.lock"
  RootGreeterPath* = "pending.json"
  RootWallpaperPath* = "wallpaper-pending.json"
  MaxImageBytes* = 2 * 1024 * 1024
  MaxJournalBytes* = 8 * 1024 * 1024
  MaxBase64Bytes = 4 * ((MaxImageBytes + 2) div 3)
  JournalLimits = JsonLimits(bytes: MaxJournalBytes, depth: 8, nodes: 4096,
    members: 256, stringBytes: MaxBase64Bytes)
  # Complete managed native-file inventory, including non-registry blocks.
  # Used for capture, validation and current transaction recovery.
  LegacyNativeFiles* = [
    "fuzzel/base.ini",
    "fuzzel/fuzzel.ini",
    "fuzzel/menu.ini",
    "fuzzel/computer-management.ini",
    "waybar/style.css",
    "waybar/style-common.css",
    "waybar/config",
    "waybar/brightness-status.json",
    "waybar/modules/app-files",
    "waybar/modules/app-notes",
    "waybar/modules/app-sleek",
    "waybar/modules/app-terminal",
    "waybar/modules/app-tuta",
    "waybar/modules/apps",
    "waybar/modules/backlight",
    "waybar/modules/battery",
    "waybar/modules/bluetooth",
    "waybar/modules/clock",
    "waybar/modules/cpu",
    "waybar/modules/disk",
    "waybar/modules/external-apps-drawer",
    "waybar/modules/external-launcher",
    "waybar/modules/external-quick-controls",
    "waybar/modules/external-taskbar",
    "waybar/modules/external-tray",
    "waybar/modules/internal-apps-drawer",
    "waybar/modules/internal-launcher",
    "waybar/modules/internal-quick-controls",
    "waybar/modules/internal-taskbar",
    "waybar/modules/internal-tray",
    "waybar/modules/keyboard",
    "waybar/modules/lock",
    "waybar/modules/memory",
    "waybar/modules/network",
    "waybar/modules/notifications",
    "waybar/modules/power",
    "waybar/modules/pulseaudio",
    "waybar/modules/screenshot",
    "waybar/modules/system",
    "waybar/modules/tomat",
    "waybar/modules/wayscriber",
    "waybar/modules/window-switcher",
    "waybar/modules/workspaces",
    "waybar/style/gtk.css",
    "waybar/style/menu.css",
    "waybar/style/workspaces.css",
    "waybar/style/tomat.css",
    "waybar/style/wayscriber.css",
    "waybar/style/apps.css",
    "waybar/style/clock.css",
    "waybar/style/audio.css",
    "waybar/style/brightness.css",
    "waybar/style/battery.css",
    "waybar/style/storage.css",
    "waybar/style/cpu.css",
    "waybar/style/memory.css",
    "waybar/style/tray.css",
    "waybar/style/system.css",
    "waybar/style/notifications.css",
    "waybar/style/lock.css",
    "waybar/style/power.css",
    "waybar/icons/apps-symbolic.svg",
    "waybar/icons/wayscriber-symbolic.svg",
    "waybar/style/taskview.css",
    "labwc-calendar-popup/style.css",
    "labwc-webapp-manager/style.css",
    "tomat/overlay.css",
    "crystal-dock/labwc/appearance.conf",
    "foot/foot.ini",
    "kitty/kitty.conf",
    "swaylock/config",
    "mako/config",
    "gtk-3.0/settings.ini",
    "gtk-4.0/settings.ini",
    "gtk-4.0/gtk.css",
    "qt5ct/qt5ct.conf",
    "qt6ct/qt6ct.conf",
    "qt5ct/colors/labwc-appearance.conf",
    "qt6ct/colors/labwc-appearance.conf",
    "Kvantum/kvantum.kvconfig",
    "labwc/themerc-override",
    "labwc/environment"]
  OptionalFiles = ["qt6ct/colors/labwc-appearance.conf", "qt5ct/colors/labwc-appearance.conf",
    "gtk-4.0/gtk.css", "Kvantum/kvantum.kvconfig", "qt5ct/qt5ct.conf", "labwc/environment"]

proc journalPath*(scope: JournalScope): string =
  case scope
  of accountFields: UserFieldsPath
  of accountTheme: UserThemePath
  of rootGreeter: RootGreeterPath
  of rootWallpaper: RootWallpaperPath

proc validToken*(value: string): bool =
  if value.len != 32: return false
  for ch in value:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  return true

proc userPath(path: string): bool =
  if path.len <= 8 or not path.startsWith(".config/"): return false
  let relative = path[8 .. ^1]
  for base in LegacyNativeFiles:
    if relative == base: return true
    if base notin OptionalFiles and relative in [base & ".internal", base & ".external"]:
      return true
  return false

proc allowedImage*(scope: JournalScope; path: string): bool =
  case scope
  of accountFields: userPath(path)
  of accountTheme: path == UserStatePath or userPath(path)
  of rootGreeter: path in ["gtkgreet.css", "gtkgreet-power.css"]
  of rootWallpaper: path == "gtkgreet.css"

proc validSetting(value: string): bool =
  if value.len < 3 or value.len > 102 or value[0] != '\'' or value[^1] != '\'':
    return false
  for i in 1 ..< value.len - 1:
    if value[i] notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '.', ' ', '+', ':', '-'}:
      return false
  return true

proc validSettings*(value: Settings): bool =
  value.colorScheme in ["'default'", "'prefer-dark'", "'prefer-light'"] and validSetting(value.gtkTheme)

proc imageLength(value: Option[string]): int =
  if value.isSome: value.get().len else: 0

proc validateJournal*(value: Journal) =
  if not validToken(value.token): invalid("invalid appearance journal token")
  if value.images.len > 256: invalid("journal path inventory exceeds limit")
  if value.scope in {accountFields, accountTheme}:
    if value.caller != 0 or (value.phase == committed and not value.filesStarted):
      invalid("invalid account journal phase metadata")
    if value.scope == accountFields and (value.oldSettings.isSome or value.newSettings.isSome):
      invalid("field journal contains unexpected desktop settings")
    if value.oldSettings.isSome != value.newSettings.isSome:
      invalid("incomplete desktop settings journal")
    if value.oldSettings.isSome and
        (not validSettings(value.oldSettings.get()) or not validSettings(value.newSettings.get())):
      invalid("invalid journal desktop settings")
  else:
    if value.greeter or value.dockRunning or value.oldSettings.isSome or value.newSettings.isSome:
      invalid("root journal contains account-only effects")
    if value.scope == rootGreeter and (value.caller == 0 or value.caller == high(uint32)):
      invalid("invalid root journal caller")
    if value.scope == rootWallpaper and value.caller != 0:
      invalid("wallpaper journal contains unexpected caller")
  var seen = initTable[string, bool]()
  var total = 0
  for image in value.images:
    if not allowedImage(value.scope, image.path) or seen.hasKey(image.path):
      invalid("appearance journal contains unauthorized or duplicate path")
    seen[image.path] = true
    if image.before == image.after:
      invalid("appearance journal contains unchanged image")
    if value.scope in {rootGreeter, rootWallpaper} and
        (image.before.isNone or image.after.isNone):
      invalid("privileged CSS journal cannot create or delete a target")
    let before = imageLength(image.before)
    let after = imageLength(image.after)
    if before > MaxImageBytes or after > MaxImageBytes:
      invalid("journal image exceeds file limit")
    total += before + after
    if total > MaxJournalImages:
      invalid("journal images exceed aggregate limit")

proc readImage(node: JsonNode): Option[string] =
  if node.kind == JNull: return none(string)
  let encoded = requireText(node, 0, MaxBase64Bytes)
  # The canonical base64 equality test rejects whitespace, surplus padding,
  # nonalphabet bytes and nonzero unused bits even if the decoder is lenient.
  var bytes: string
  try:
    bytes = base64.decode(encoded)
  except ValueError:
    invalid("invalid appearance journal image encoding")
  if bytes.len > MaxImageBytes or base64.encode(bytes) != encoded:
    invalid("noncanonical or oversized journal image")
  return some(move(bytes))

proc settingNode(node: JsonNode): Option[Settings] =
  if node.kind == JNull: return none(Settings)
  exactKeys(node, ["color-scheme", "gtk-theme"])
  let value = Settings(colorScheme: requireText(node["color-scheme"], 3, 102),
    gtkTheme: requireText(node["gtk-theme"], 3, 102))
  if not validSettings(value): invalid("invalid desktop settings image")
  return some(value)

proc parseJournal*(data: string; scope: JournalScope): Journal =
  let node = strictJson(data, JournalLimits)
  if node.kind != JObject: invalid("journal is not an object")
  case scope
  of accountFields:
    exactKeys(node, ["schema", "token", "phase", "old", "new",
      "greeter", "dockRunning", "filesStarted"])
  of accountTheme:
    exactKeys(node, ["schema", "token", "phase", "old", "new",
      "greeter", "dockRunning", "filesStarted", "oldSettings", "newSettings"])
  of rootGreeter:
    exactKeys(node, ["schema", "token", "phase", "old", "new", "caller", "kind"])
  of rootWallpaper:
    exactKeys(node, ["schema", "token", "phase", "old", "new"])
  discard requireInt(node["schema"], 1, 1)
  result.scope = scope
  result.token = requireText(node["token"], 32, 32)
  case requireText(node["phase"], 8, 9)
  of "prepared": result.phase = prepared
  of "committed": result.phase = committed
  else: invalid("unknown journal phase")
  if scope in {accountFields, accountTheme}:
    result.greeter = requireBool(node["greeter"])
    result.dockRunning = requireBool(node["dockRunning"])
    result.filesStarted = requireBool(node["filesStarted"])
    if scope == accountTheme:
      result.oldSettings = settingNode(node["oldSettings"])
      result.newSettings = settingNode(node["newSettings"])
  elif scope == rootGreeter:
    if node["caller"].kind != JInt:
      invalid("root journal missing caller identity")
    let caller = node["caller"].getBiggestInt()
    if caller <= 0 or caller >= BiggestInt(high(uint32)):
      invalid("root journal caller outside UID range")
    result.caller = uint32(caller)
    case requireText(node["kind"], 5, 6)
    of "theme": result.greeterKind = greeterTheme
    of "fields": result.greeterKind = greeterFields
    else: invalid("unknown root transaction kind")
  let old = node["old"]
  let newer = node["new"]
  if old.kind != JObject or newer.kind != JObject or old.len != newer.len or old.len > 256:
    invalid("invalid journal image maps")
  var total = 0
  for path, before in old.pairs:
    if not allowedImage(scope, path) or not newer.hasKey(path):
      invalid("unauthorized or unmatched journal path")
    let pair = ImagePair(path: path, before: readImage(before), after: readImage(newer[path]))
    total += imageLength(pair.before) + imageLength(pair.after)
    if total > MaxJournalImages: invalid("journal aggregate image limit")
    result.images.add(pair)
  result.images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  validateJournal(result)

proc imageNode(value: Option[string]): JsonNode =
  if value.isNone: newJNull() else: newJString(base64.encode(value.get()))

proc settingsNode(value: Option[Settings]): JsonNode =
  if value.isNone: return newJNull()
  return %* {"color-scheme": value.get().colorScheme, "gtk-theme": value.get().gtkTheme}

proc encodeJournal*(value: Journal): string =
  validateJournal(value)
  let node = newJObject()
  node["schema"] = newJInt(1)
  node["token"] = newJString(value.token)
  node["phase"] = newJString(if value.phase == prepared: "prepared" else: "committed")
  node["old"] = newJObject()
  node["new"] = newJObject()
  var images = value.images
  images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  for pair in images:
    node["old"][pair.path] = imageNode(pair.before)
    node["new"][pair.path] = imageNode(pair.after)
  if value.scope in {accountFields, accountTheme}:
    node["greeter"] = newJBool(value.greeter)
    node["dockRunning"] = newJBool(value.dockRunning)
    node["filesStarted"] = newJBool(value.filesStarted)
    if value.scope == accountTheme:
      node["oldSettings"] = settingsNode(value.oldSettings)
      node["newSettings"] = settingsNode(value.newSettings)
  elif value.scope == rootGreeter:
    node["caller"] = newJInt(BiggestInt(value.caller))
    node["kind"] = newJString(if value.greeterKind == greeterTheme: "theme" else: "fields")
  result = $node & "\n"
  if result.len > MaxJournalBytes: invalid("serialized journal exceeds limit")

proc fieldJournal*(plan: FieldPlan; token: string; dockWasRunning: bool): Journal =
  result = Journal(scope: accountFields, phase: prepared, token: token,
    greeter: plan.greeterUpdates.len > 0,
    dockRunning: dockWasRunning and plan.dockQuiescence, filesStarted: false)
  for change in plan.userChanges:
    result.images.add(ImagePair(path: relativeUserPath(change.target, change.variant),
      before: some(change.before), after: some(change.after)))
  result.images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  validateJournal(result)
