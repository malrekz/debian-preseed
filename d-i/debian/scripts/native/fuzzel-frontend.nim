# Included only in the full native Fuzzel frontend build. The generated
# contract owns fixed option sets, profile font names and ordered icon rules.
# All filesystem and command authority remains here and in the supervisor.
import std/[tables, sets]
import desktop_picker_runtime
include fuzzel_contract

when not defined(fuzzelFrontendContractTest):
  const
    desktopConfig = "__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"
    outputResolver = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-watch"
    fuzzelBinary = "__INSTALLER_PATH_DIR_USR__/bin/fuzzel"

const
  rawInputLimit = 1048576
  rowMax = 4096
  cacheMax = 4096

type
  FrontSettings = Table[string, string]
  FrontOptions = object
    mode, configMode, scope, palette, prompt, output: string
    powerConfirmation, managedIcons, rootMenu, nul: bool
    argv: seq[string]

{.emit: """
#include <string.h>
#include <sys/random.h>
/* Admit one owner of the existing runtime lock before any resolver work.
 * The prepared-state compatibility path uses the identical lock inode. */
static int frontend_lock(const char *root, int *lockfd) {
    struct stat s, named;
    *lockfd = -1;
    rootfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootfd < 0 || fstat(rootfd, &s) || !private_dir(&s)) return -1;
    int fd = openat(rootfd, "labwc-fuzzel.lock",
                    O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &s) || !private_file(&s)) { close(fd); return -1; }
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        int busy = errno == EAGAIN || errno == EWOULDBLOCK;
        close(fd); return busy ? 1 : -1;
    }
    if (fstatat(rootfd, "labwc-fuzzel.lock", &named, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(&s, &named) || !private_file(&named)) { close(fd); return -1; }
    *lockfd = fd;
    return 0;
}
static int frontend_stage(const char *data, size_t length, char *leaf) {
    static const char prefix[] = "labwc-fuzzel-menu.";
    memcpy(leaf, prefix, sizeof prefix - 1);
    for (unsigned tries = 0; tries < 16; ++tries) {
        unsigned char random[8];
        if (getrandom(random, sizeof random, GRND_NONBLOCK) != sizeof random) return -1;
        for (size_t i = 0; i < sizeof random; ++i)
            leaf[sizeof prefix - 1 + i] = "abcdefghijklmnopqrstuvwxyz0123456789"[random[i] % 36];
        leaf[sizeof prefix - 1 + 8] = 0;
        if (mkdirat(rootfd, leaf, 0700)) {
            if (errno == EEXIST) continue;
            return -1;
        }
        workfd = openat(rootfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (workfd < 0 || fstat(workfd, &work_identity) || !private_dir(&work_identity)) {
            if (workfd >= 0) close(workfd);
            workfd = -1;
            return -1;
        }
        int fd = openat(workfd, "input", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) { handoff_cleanup(leaf); return -1; }
        size_t used = 0;
        unsigned interruptions = 0;
        while (used < length) {
            ssize_t n = write(fd, data + used, length - used);
            if (n < 0 && errno == EINTR && ++interruptions <= 64) continue;
            if (n <= 0) break;
            interruptions = 0; used += (size_t)n;
        }
        struct stat before, after;
        int valid = used == length && !fstat(fd, &before) && private_file(&before);
        if (close(fd)) valid = 0;
        if (!valid) { handoff_cleanup(leaf); return -1; }
        fd = handoff_open("input", 2097152);
        if (fd < 0 || fstat(fd, &after) || !same_inode(&before, &after) ||
            after.st_size != (off_t)length) {
            if (fd >= 0) close(fd);
            handoff_cleanup(leaf); return -1;
        }
        return fd;
    }
    return -1;
}
""".}
proc frontendLock(root: cstring, lockfd: ptr cint): cint {.importc: "frontend_lock", nodecl.}
proc frontendStage(data: cstring, length: csize_t, leaf: cstring): cint {.importc: "frontend_stage", nodecl.}

proc pickerMode(options: FrontOptions): bool = options.mode != "launcher"
proc setting(settings: FrontSettings, name: string): string = settings.getOrDefault(name)

proc validKey(key: string): bool =
  if key.len == 0 or key[0] notin {'A'..'Z'}: return false
  for ch in key:
    if ch notin {'A'..'Z','0'..'9','_'}: return false
  true

proc mergeSettings(settings: var FrontSettings, data: string) =
  if data.len > 262144: raise newException(ValueError, "desktop configuration bound")
  var seen = initHashSet[string]()
  for line in dpSettingsLines(data):
    let equal = line.find('=')
    let key = if equal < 0: line else: line[0..<equal]
    if not key.startsWith("FUZZEL_") and key != "LABWC_OUTPUT_INTERNAL_PREFIXES": continue
    if equal < 0 or not validKey(key) or key in seen:
      raise newException(ValueError, "invalid installed Fuzzel setting")
    seen.incl(key)
    settings[key] = dpLiteralWord(line[equal+1..^1])

proc installedSettings(): FrontSettings =
  result = initTable[string, string]()
  for key, value in envPairs(): result[key] = value
  let path = when defined(fuzzelFrontendContractTest): getEnv("FUZZEL_FIXTURE_CONFIG") else: desktopConfig
  var meta: DesktopMeta
  if not dpMeta(path, meta):
    if osLastError() == OSErrorCode(ENOENT): return
    raise newException(IOError, "desktop configuration inaccessible")
  var data: string
  if not dpRead(path, Uid(0), 262144, data, exact = 0o644, group = 0):
    raise newException(IOError, "desktop configuration metadata")
  mergeSettings(result, data)

proc outputName(value: string): string =
  if value.len == 0 or value.len > 128 or value[0] notin {'A'..'Z','a'..'z','0'..'9'}:
    raise newException(ValueError, "invalid Fuzzel output")
  for ch in value:
    if ch notin {'A'..'Z','a'..'z','0'..'9','.','_','-'}:
      raise newException(ValueError, "invalid Fuzzel output")
  value

proc parseOptions(args: seq[string], settings: FrontSettings): FrontOptions =
  var count = 0
  if args.len > 256: raise newException(ValueError, "Fuzzel argument count")
  for word in args:
    count += word.len + 1
    if count > 65536 or '\0' in word or validateUtf8(word) != -1:
      raise newException(ValueError, "Fuzzel argument bound")
  result.mode = "launcher"
  var i = 0
  if args.len > 0:
    case args[0]
    of "launcher", "action", "menu", "computer-management", "power-confirm":
      result.mode = args[0]; inc i
    else: discard
  result.configMode = if result.mode == "action" or result.mode == "power-confirm": "menu" else: result.mode
  result.powerConfirmation = result.mode == "power-confirm"
  if result.mode == "power-confirm" or result.mode == "computer-management": result.mode = "menu"
  let managed = settings.getOrDefault("LABWC_FUZZEL_MANAGED_ICONS", "0")
  let root = settings.getOrDefault("LABWC_FUZZEL_ROOT_MENU", "0")
  if (managed != "0" and managed != "1") or (root != "0" and root != "1"):
    raise newException(ValueError, "invalid managed Fuzzel flags")
  result.managedIcons = managed == "1"
  result.rootMenu = root == "1"
  result.scope = settings.getOrDefault("LABWC_FUZZEL_LOG_SCOPE", "desktop")
  result.palette = settings.getOrDefault("LABWC_FUZZEL_PALETTE", "desktop")
  if (result.scope != "desktop" and result.scope != "computer-management" and
      result.scope != "android-debug-bridge") or
      (result.palette != "desktop" and result.palette != "computer-management"):
    raise newException(ValueError, "invalid Fuzzel context")
  var haveOutput = false
  var haveDmenu = false
  while i < args.len:
    let word = args[i]
    inc i
    let equal = word.find('=')
    let key = if equal < 0: word else: word[0..<equal]
    var value = if equal < 0: "" else: word[equal+1..^1]
    if word == "--output" or word == "-o" or key == "--output" or
        (word.startsWith("-o") and not word.startsWith("--")):
      if haveOutput: raise newException(ValueError, "duplicate Fuzzel output")
      haveOutput = true
      if word == "--output" or word == "-o":
        if i == args.len: raise newException(ValueError, "missing Fuzzel output")
        value = args[i]; inc i
      elif word.startsWith("-o"):
        value = word[2..^1]
      result.output = outputName(value)
      continue
    if key in profileOptions:
      raise newException(ValueError, "profile-owned Fuzzel geometry")
    for option in profileOptions:
      if option.len == 2 and word.startsWith(option):
        raise newException(ValueError, "profile-owned Fuzzel geometry")
    if word == "--dmenu" or word == "-d" or word == "--dmenu0":
      if result.mode == "launcher": result.mode = "menu"
      result.nul = result.nul or word == "--dmenu0"
      haveDmenu = true
    elif word in valueOptions:
      if i == args.len: raise newException(ValueError, "missing Fuzzel option value")
      value = args[i]; inc i
      if word == "--prompt" or word == "--prompt-only" or word == "-p": result.prompt = value
      result.argv.add(word); result.argv.add(value)
      continue
    elif equal >= 0 and ((key in valueOptions and key.startsWith("--")) or
        key == "--password" or key == "--filter-desktop" or key == "--log-colorize"):
      if key == "--prompt" or key == "--prompt-only": result.prompt = value
    elif word.startsWith("-p") and not word.startsWith("--") and word.len > 2:
      result.prompt = word[2..^1]
    elif word notin flagOptions:
      raise newException(ValueError, "unsupported Fuzzel argument")
    result.argv.add(word)
  if result.pickerMode and not haveDmenu: result.argv.add("--dmenu")

proc internalPrefixes(settings: FrontSettings): seq[string] =
  let value = settings.setting("LABWC_OUTPUT_INTERNAL_PREFIXES")
  if value.len == 0: raise newException(ValueError, "missing internal output policy")
  for ch in value:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_','-','.',' '}:
      raise newException(ValueError, "invalid internal output policy")
  for prefix in strutils.splitWhitespace(value):
    if prefix.len > 32: raise newException(ValueError, "internal output prefix bound")
    result.add(outputName(prefix))
  if result.len == 0: raise newException(ValueError, "empty internal output policy")

proc explicitOutput(options: FrontOptions, settings: FrontSettings): string =
  result = if options.output.len > 0: options.output else: settings.setting("WAYBAR_OUTPUT_NAME")
  if result.len > 0: result = outputName(result)

proc topologyKey(root: string, settings: FrontSettings, prefixes: seq[string]): JsonNode =
  let display = settings.setting("WAYLAND_DISPLAY")
  if not display.startsWith("wayland-") or display.len <= 8: return nil
  for ch in display[8..^1]:
    if ch notin {'0'..'9'}: return nil
  var socket, topology, marker: DesktopMeta
  let directory = root / "labwc"
  if not dpMeta(root / display, socket) or (socket[2] and 0o170000'u64) != 0o140000'u64 or
      socket[3] != uint64(getuid()) or not dpPrivateDir(directory): return nil
  for path in [root / "labwc-session-closing", directory / "output-idle-topology.state",
               directory / "output-idle-topology.restore"]:
    if dpMeta(path, marker) or osLastError() != OSErrorCode(ENOENT): return nil
  if not dpMeta(directory / "output-topology.state", topology) or
      (topology[2] and 0o177777'u64) != 0o100600'u64 or
      topology[3] != uint64(getuid()) or topology[5] != 1 or
      topology[6] == 0 or topology[6] > rawInputLimit.uint64: return nil
  for index in [0, 1, 8]:
    if socket[index] > uint64(high(BiggestInt)): return nil
  for index in [0, 1, 7, 8]:
    if topology[index] > uint64(high(BiggestInt)): return nil
  %*[display, BiggestInt(socket[0]), BiggestInt(socket[1]), BiggestInt(socket[8]),
     BiggestInt(topology[0]), BiggestInt(topology[1]), BiggestInt(topology[7]),
     BiggestInt(topology[8]), settings.setting("LABWC_FUZZEL_OUTPUT_CLASS"), prefixes]

proc resolveOutput(root: string, settings: FrontSettings, prefixes: seq[string]): string =
  if settings.setting("LABWC_FUZZEL_OUTPUT_CLASS") notin ["","INTERNAL","EXTERNAL"]:
    raise newException(ValueError, "invalid Fuzzel output class")
  let key = topologyKey(root, settings, prefixes)
  let observed = dpNow()
  let path = root / "labwc-fuzzel-output.json"
  var raw: string
  if key != nil and dpRead(path, getuid(), cacheMax, raw):
    try:
      let record = parseJson(raw)
      if record.kind == JObject and record["version"].getInt() == 1 and
          record["key"] == key and record["observed"].kind == JInt and
          record["observed"].getBiggestInt() <= observed and
          record["observed"].getBiggestInt() > observed - 2000000000'i64 and
          record["output"].kind == JString and key == topologyKey(root, settings, prefixes):
        return outputName(record["output"].getStr())
    except CatchableError: discard
  let resolver = when defined(fuzzelFrontendContractTest): getEnv("FUZZEL_FIXTURE_RESOLVER") else: outputResolver
  let response = dpRun(@[resolver, "--menu-output"], limit = 129, quiet = true, timeout = 5000)
  if response.status != 0: raise newException(IOError, "output resolution failed")
  result = outputName(strutils.strip(response.output, leading = false, chars = {'\n'}))
  if key != nil and key == topologyKey(root, settings, prefixes):
    let value = $(%*{"version": 1, "key": key, "observed": observed, "output": result})
    if value.len <= cacheMax: discard dpAtomic(path, root / "labwc-fuzzel-output.", value)

proc configName(options: FrontOptions): string =
  var mode = options.configMode
  if options.pickerMode:
    if mode == "launcher": mode = "menu"
    if options.palette == "computer-management": mode = "computer-management"
  case mode
  of "launcher": "fuzzel.ini"
  of "menu": "menu.ini"
  of "computer-management": "computer-management.ini"
  else: raise newException(ValueError, "invalid Fuzzel config mode")

proc configPath(options: FrontOptions, settings: FrontSettings): string =
  let accountValue = when defined(fuzzelFrontendContractTest): getEnv("FUZZEL_FIXTURE_HOME") else: dpHome()
  let account = dpReal(accountValue)
  let configured = settings.setting("HOME")
  let home = dpReal(if configured.len > 0: configured else: ".")
  var info: DesktopMeta
  if account.len == 0 or home != account or not dpMeta(account, info, true) or
      (info[2] and 0o170000'u64) != 0o40000'u64:
    raise newException(ValueError, "desktop account home mismatch")
  let configuredRoot = settings.setting("XDG_CONFIG_HOME")
  var root = account / ".config"
  if configuredRoot.len > 0:
    root = dpReal(configuredRoot)
    if root.len == 0 or (root != account and not root.startsWith(account & "/")):
      raise newException(ValueError, "XDG config root outside desktop account")
  result = root / "fuzzel" / configName(options)
  if not dpMeta(result, info) or (info[2] and 0o170000'u64) != 0o100000'u64 or
      info[3] != uint64(getuid()) or info[5] != 1 or
      (info[2] and 0o022'u64) != 0 or posix.access(result.cstring, R_OK) != 0:
    raise newException(IOError, "missing trusted Fuzzel configuration")

const fontConfigLimit = 65536

proc parseFontFamilies(data: string): seq[string] =
  if data.len > fontConfigLimit or validateUtf8(data) != -1 or '\0' in data:
    raise newException(ValueError, "invalid Fuzzel font configuration")
  var section = "main"
  var found = false
  var value: string
  for raw in data.split('\n'):
    let line = strutils.strip(raw, chars = {' ', '\t', '\r'})
    if line.len == 0 or line.startsWith("#"): continue
    if line.startsWith("[") and line.endsWith("]"):
      section = line[1..<line.len-1]
      continue
    let at = line.find('=')
    let key = strutils.strip(if at < 0: line else: line[0..<at], chars = {' ', '\t'})
    if section != "main" or key != "font": continue
    if at < 0 or found: raise newException(ValueError, "invalid or duplicate Fuzzel font")
    found = true
    value = line[at+1..^1]
  if not found: return @["sans-serif", "emoji"]
  let parts = value.split(',')
  if parts.len > 16: raise newException(ValueError, "Fuzzel font family count")
  for part in parts:
    let family = strutils.strip(part, chars = {' ', '\t'})
    if family.len == 0 or family.len > 128 or
        family[0] notin {'A'..'Z','a'..'z','0'..'9'}:
      raise newException(ValueError, "invalid Fuzzel font family")
    for ch in family:
      if ch notin {'A'..'Z','a'..'z','0'..'9',' ','.','_','+','-'}:
        raise newException(ValueError, "invalid Fuzzel font family")
    result.add(family)

proc readFontFamilies(config: string): seq[string] =
  let path = config.parentDir / "base.ini"
  var info: DesktopMeta
  if not dpMeta(path, info):
    if osLastError() == OSErrorCode(ENOENT): return parseFontFamilies("")
    raise newException(IOError, "Fuzzel base configuration inaccessible")
  var data: string
  if not dpRead(path, getuid(), fontConfigLimit, data, exact = 0, forbidden = 0o022):
    raise newException(IOError, "unsafe Fuzzel base configuration")
  parseFontFamilies(data)

proc geometry(options: FrontOptions, settings: FrontSettings,
              prefixes: seq[string], chosen, config: string, fontFamilies: seq[string]): seq[string] =
  var outputClass = "DEFAULT"
  if chosen.len > 0:
    discard outputName(chosen)
    outputClass = "EXTERNAL"
    for prefix in prefixes:
      if chosen.startsWith(prefix & "-") or
          (chosen.startsWith(prefix) and chosen.len > prefix.len and chosen[prefix.len] in {'0'..'9'}):
        outputClass = "INTERNAL"; break
  elif settings.setting("LABWC_FUZZEL_OUTPUT_CLASS").len > 0:
    outputClass = settings.setting("LABWC_FUZZEL_OUTPUT_CLASS")
    if outputClass notin ["INTERNAL","EXTERNAL"]:
      raise newException(ValueError, "invalid Fuzzel output class")
  let mode = if options.pickerMode: "MENU" else: "LAUNCHER"
  var values = initTable[string, string]()
  for item in [("FONT_SIZE",8,32),("HORIZONTAL_PADDING",0,64),("VERTICAL_PADDING",0,64),
               ("INNER_PADDING",0,64),("LINE_HEIGHT",8,64),("BORDER_WIDTH",0,32),
               ("BORDER_RADIUS",0,128),("WIDTH",20,200),("LINES",4,40)]:
    let name = "FUZZEL_" & (if item[0] in ["WIDTH","LINES"]: mode & "_" else: "") &
      outputClass & "_" & item[0]
    let value = settings.setting(name)
    if value.len == 0 or value.len > 3 or (value.len > 1 and value[0] == '0'):
      raise newException(ValueError, "invalid profile integer")
    for ch in value:
      if ch notin {'0'..'9'}: raise newException(ValueError, "invalid profile integer")
    let number = parseInt(value)
    if number < item[1] or number > item[2]: raise newException(ValueError, "profile integer out of range")
    values[item[0]] = value
  if options.powerConfirmation:
    values["WIDTH"] = "60"; values["LINES"] = "4"
  var fonts: seq[string]
  for family in fontFamilies: fonts.add(family & ":size=" & values["FONT_SIZE"])
  result = @["--config=" & config, "--font=" & fonts.join(",")]
  for item in [("width","WIDTH"),("lines","LINES"),("horizontal-pad","HORIZONTAL_PADDING"),
               ("vertical-pad","VERTICAL_PADDING"),("inner-pad","INNER_PADDING"),
               ("line-height","LINE_HEIGHT"),("border-width","BORDER_WIDTH"),("border-radius","BORDER_RADIUS")]:
    result.add("--" & item[0] & "=" & values[item[1]])
  result.add(options.argv)
  if chosen.len > 0: result.add("--output=" & chosen)

proc numberedClose(label: string): bool =
  var i = 0
  while i < label.len and label[i] in {'0'..'9'}: inc i
  if i == 0 or i == label.len: return false
  let boundary = i
  while i < label.len and label[i] in {' ','\t','\v','\f'}: inc i
  i > boundary and label[i..^1] == "Close"

proc backChoice(label: string): bool =
  label in ["Back","← Back","Exit","Close","Cancel"] or numberedClose(label)

proc decorate(data: string, options: FrontOptions, p: var Prepared): string =
  if data.len > rawInputLimit: raise newException(ValueError, "picker input bound")
  p.mapping = newJObject()
  p.managed = options.pickerMode and options.managedIcons and not options.nul
  let separator = if options.nul: '\0' else: '\n'
  var rows: seq[string]
  if data.len > 0:
    rows = data.split(separator)
    if rows.len > 0 and rows[^1].len == 0 and data[^1] == separator: rows.setLen(rows.len - 1)
  if rows.len > (if p.managed or options.nul: 1024 else: 4097):
    raise newException(ValueError, "picker row bound")
  var haveBack = false
  for number, raw in rows:
    if raw.len > rowMax: raise newException(ValueError, "picker row byte bound")
    if not p.managed: continue
    if '\0' in raw or '\x1f' in raw or '\r' in raw or validateUtf8(raw) != -1:
      raise newException(ValueError, "managed picker controls")
    haveBack = haveBack or backChoice(raw)
    var shown = raw
    for prefix in ["⮞","","★"]:
      if raw.startsWith(prefix) and raw.len > prefix.len and raw[prefix.len] in {' ','\t','\v','\f'}:
        var i = prefix.len
        while i < raw.len and raw[i] in {' ','\t','\v','\f'}: inc i
        shown = raw[i..^1]; break
    if shown == "← Back" or (not options.rootMenu and (raw in ["Exit","Close","Cancel"] or numberedClose(raw))):
      shown = "Back"
    var visible = shown
    var serial = 1
    while p.mapping.hasKey(visible):
      visible = shown & " [" & $(number + 1) & ":" & $serial & "]"
      inc serial
    p.mapping[visible] = %raw
    result.add(visible & "\0icon\x1f" & iconFor(shown, options.prompt) & "\n")
    if result.len > maxInput: raise newException(ValueError, "decorated picker bound")
  if not p.managed: return data
  if not options.rootMenu and not haveBack:
    var visible = "Back"
    var serial = 1
    while p.mapping.hasKey(visible):
      visible = "Back [" & $(rows.len + 1) & ":" & $serial & "]"
      inc serial
    p.mapping[visible] = %""
    result.add(visible & "\0icon\x1f" & backIcon & "\n")
    if result.len > maxInput: raise newException(ValueError, "decorated picker bound")

proc fromOptions(options: FrontOptions): Prepared =
  Prepared(mode: options.mode, scope: options.scope, picker: options.pickerMode, nul: options.nul,
           mapping: newJObject())

when defined(fuzzelFrontendContractTest):
  proc fixtureSettings(value: JsonNode): FrontSettings =
    if value.kind != JObject: raise newException(ValueError, "fixture settings")
    for key, raw in value:
      if raw.kind != JString: raise newException(ValueError, "fixture setting")
      result[key] = raw.getStr()

  proc frontendContract(): int =
    let input = dpInput(8 * 1024 * 1024, 10000)
    if input.status != 0: return 2
    let fixture = parseJson(input.output)
    var settings = fixtureSettings(fixture["settings"])
    if fixture.hasKey("config"): mergeSettings(settings, fixture["config"].getStr())
    if paramStr(1) == "--settings-contract":
      var value = newJObject()
      for key, text in settings: value[key] = %text
      stdout.writeLine($value)
      return 0
    var args: seq[string]
    for arg in fixture["args"]: args.add(arg.getStr())
    let options = parseOptions(args, settings)
    let prefixes = internalPrefixes(settings)
    var output = explicitOutput(options, settings)
    if output.len == 0: output = fixture["resolved"].getStr()
    var prepared = fromOptions(options)
    let fontData = if fixture.hasKey("fontConfig"): fixture["fontConfig"].getStr() else: ""
    prepared.argv = geometry(options, settings, prefixes, output, fixture["configPath"].getStr(),
                             parseFontFamilies(fontData))
    let data = if prepared.picker: decorate(fixture["data"].getStr(), options, prepared) else: ""
    stdout.writeLine($( %*{"argv": prepared.argv, "mode": prepared.mode, "scope": prepared.scope,
      "picker": prepared.picker, "nul": prepared.nul, "managed": prepared.managed,
      "mapping": prepared.mapping, "data": data, "configName": configName(options)} ))
    0

proc frontendMain(): int =
  when defined(fuzzelFrontendContractTest):
    if paramCount() == 1 and paramStr(1) in ["--contract","--settings-contract"]:
      return frontendContract()
  if getuid() == 0 and geteuid() == 0 and paramCount() == 1 and paramStr(1) == "--installer-self-test":
    var settings = initTable[string, string]()
    mergeSettings(settings, "LABWC_OUTPUT_INTERNAL_PREFIXES='eDP LVDS'\nFUZZEL_DEFAULT_FONT_SIZE=12 # fixture\n")
    settings["LABWC_FUZZEL_MANAGED_ICONS"] = "1"
    let opts = parseOptions(@["power-confirm", "--prompt=System"], settings)
    var prepared = fromOptions(opts)
    let data = decorate("Back\nBack\n", opts, prepared)
    if internalPrefixes(settings) != @["eDP", "LVDS"] or
        not opts.powerConfirmation or not prepared.managed or prepared.mapping.len != 2 or
        prepared.mapping["Back [2:1]"].getStr() != "Back" or data.len == 0 or
        iconFor("Back", "System").len == 0 or
        parseFontFamilies("[main]\nfont=Example Sans,Example Emoji\n") != @["Example Sans", "Example Emoji"]:
      return 2
    return 0
  if getuid() == 0 or getuid() != geteuid(): return 2
  if dpInit() != 0: return 2
  discard umask(Mode(0o077))
  let settings = installedSettings()
  let options = parseOptions(commandLineParams(), settings)
  var prepared = fromOptions(options)
  let binary = when defined(fuzzelFrontendContractTest): getEnv("FUZZEL_FIXTURE_PICKER") else: fuzzelBinary
  if not binary.isAbsolute() or posix.access(binary.cstring, X_OK) != 0: return 2
  let root = settings.setting("XDG_RUNTIME_DIR")
  if not root.isAbsolute(): return 2
  var lockfd: cint
  let locked = frontendLock(root.cstring, addr lockfd)
  if locked == 1:
    prepared.logEvent("already-open", "mode=" & options.mode)
    return (if prepared.picker: 3 else: 0)
  if locked != 0: return 2
  defer: discard posix.close(lockfd)
  let prefixes = internalPrefixes(settings)
  var chosen = explicitOutput(options, settings)
  if chosen.len == 0 and settings.setting("WAYLAND_DISPLAY").len > 0:
    try:
      chosen = resolveOutput(root, settings, prefixes)
    except CatchableError:
      let cancelled = dpCancel()
      if cancelled > 0:
        return (if prepared.picker and cancelled == SIGINT: 3 else: 128 + int(cancelled))
      if dpOutcomeUnknown():
        stderr.writeLine("fatal: Fuzzel output resolver outcome unknown; no picker dispatched")
      raise
  let config = configPath(options, settings)
  prepared.argv = geometry(options, settings, prefixes, chosen, config, readFontFamilies(config))
  var leaf: array[64, char]
  var input = -1.cint
  var known = true
  defer:
    if input >= 0: discard posix.close(input)
    if leaf[0] != '\0':
      if known: cleanup(cast[cstring](addr leaf[0]))
      else: stderr.writeLine("fatal: Fuzzel outcome-unknown; retained runtime evidence")
  if prepared.picker:
    let raw = dpInput(rawInputLimit, 10000)
    if raw.status != 0:
      return (if raw.status == 130: 3 elif raw.status >= 128: raw.status else: 2)
    let data = decorate(raw.output, options, prepared)
    input = frontendStage(data.cstring, csize_t(data.len), cast[cstring](addr leaf[0]))
    if input < 0: return 2
  let cancelled = dpCancel()
  if cancelled != 0:
    return (if cancelled < 0: 2 elif prepared.picker and cancelled == SIGINT: 3 else: 128 + int(cancelled))
  prepared.logEvent("opened", "mode=" & prepared.mode & " status=0")
  result = supervise(prepared, input, known)
  prepared.logEvent("completed", "mode=" & prepared.mode & " status=" & $result)
