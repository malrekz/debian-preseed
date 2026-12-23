# Native main-menu presentation owner. GIO discovery and selected launch
# retain separate workers; the cache and labels can never supply an Exec.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native desktop menu target".}
import std/[algorithm, json, os, posix, sets, strutils, tables, unicode]
import desktop_picker_runtime
include main_menu_contract

when not defined(mainUiContractTest):
  const
    catalogWorker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-main-catalog"
    launchWorker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-main-launch"
    picker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"

const
  localShare = "__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__"
  systemShare = "__INSTALLER_PATH_DIR_USR_SHARE__"
  runtimePrefix = "__INSTALLER_PATH_DIR_RUN_USER__/"
  maxApps = 4096
  maxMenu = 1048576
  maxCatalog = 8 * 1024 * 1024
  maxCache = 4 * 1024 * 1024
  back = "Back"
  cacheName = "labwc-main-menu-catalog.json"

type
  App = object
    id, action, name, category, icon, executable, filename, folded: string
  Choice = object
    label, icon, id, action: string
  Request = object
    list, search: bool
    launch, action, debug: string
    haveLaunch, haveAction, haveDebug: bool

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>
/* Stable inode lease for the complete navigation workflow. The Fuzzel
 * lock alone protects only a single picker and cannot protect its parent
 * marker between submenus. Never unlink the lease file. */
static int menu_lease(const char *root) {
    struct stat s, named;
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return -1;
    int fd = -1, rc = -1;
    if (fstat(dir, &s) || !S_ISDIR(s.st_mode) || s.st_uid != getuid() ||
        (s.st_mode & 07777) != 0700) goto done;
    mode_t previous_mask = umask(0077);
    fd = openat(dir, "labwc-main-menu.lock",
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    umask(previous_mask);
    if (fd < 0 || fstat(fd, &s) || !S_ISREG(s.st_mode) ||
        s.st_uid != getuid() || s.st_nlink != 1 || (s.st_mode & 07777) != 0600) goto done;
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) rc = -2;
        goto done;
    }
    if (fstatat(dir, "labwc-main-menu.lock", &named, AT_SYMLINK_NOFOLLOW) ||
        s.st_dev != named.st_dev || s.st_ino != named.st_ino ||
        named.st_nlink != 1 || named.st_mode != s.st_mode || named.st_uid != s.st_uid) goto done;
    rc = fd; fd = -1;
done:
    if (fd >= 0) close(fd);
    close(dir);
    return rc;
}
static int marker_matches(const char *path, const struct stat *owned) {
    struct stat named;
    return !lstat(path, &named) && S_ISREG(named.st_mode) &&
           owned->st_dev == named.st_dev && owned->st_ino == named.st_ino &&
           owned->st_uid == named.st_uid && owned->st_gid == named.st_gid &&
           owned->st_mode == named.st_mode && named.st_nlink == 1;
}
static int menu_marker(const char *path, int active) {
    char value[32], observed[33];
    int length = snprintf(value, sizeof value, "%ld\n", (long)getpid());
    if (length <= 0 || length >= (int)sizeof value) return 0;
    int fd = open(path, (active ? O_WRONLY | O_CREAT : O_RDONLY) |
                  O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return !active && errno == ENOENT;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_uid != getuid() ||
        s.st_nlink != 1 || (s.st_mode & 07777) != 0600 ||
        !marker_matches(path, &s)) { close(fd); return 0; }
    int ok = 0;
    if (active) {
        if (!ftruncate(fd, 0)) {
            size_t written = 0;
            while (written < (size_t)length) {
                ssize_t n = write(fd, value + written, (size_t)length - written);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                written += (size_t)n;
            }
            ok = written == (size_t)length && marker_matches(path, &s);
            /* The navigation lease is held. Remove only our incomplete inode. */
            if (!ok && marker_matches(path, &s))
                (void)unlink(path);
        }
    } else {
        ssize_t n;
        do { n = read(fd, observed, sizeof observed); } while (n < 0 && errno == EINTR);
        if (n == length && !memcmp(observed, value, (size_t)length) &&
            marker_matches(path, &s))
            ok = unlink(path) == 0;
    }
    if (close(fd)) ok = 0;
    return ok;
}
""".}
proc markerRaw(path: cstring, active: cint): cint {.importc: "menu_marker", nodecl.}
proc menuLease(root: cstring): cint {.importc: "menu_lease", nodecl.}

proc safeIcon(value: string): string =
  if value.len == 0 or value.len > 4096 or validateUtf8(value) != -1:
    return defaultMenuIcon
  for ch in value.runes:
    if dpControl(ch) or int(ch) in [0x2028, 0x2029]: return defaultMenuIcon
  if '/' in value and not value.isAbsolute(): return defaultMenuIcon
  value

proc displayText(value: string): string =
  for ch in value.runes:
    let n = int(ch)
    if n == 92: result.add("\\\\")
    elif dpControl(ch) or n in [0x2028,0x2029,0x202a,0x202b,0x202c,0x202d,0x202e,0x2066,0x2067,0x2068,0x2069]:
      result.add("\\u" & strutils.toLowerAscii(toHex(n, 4)))
    else: result.add(ch.toUTF8())

proc required(row: JsonNode, key: string): string =
  if not row.hasKey(key) or row[key].kind != JString:
    raise newException(ValueError, "invalid catalog field")
  result = row[key].getStr()
  if result.len > 4096 or validateUtf8(result) != -1 or '\0' in result:
    raise newException(ValueError, "catalog field bound")

proc normalize(rows: JsonNode, raw: bool): seq[App] =
  if rows.kind != JArray or rows.len > maxApps:
    raise newException(ValueError, "catalog row bound")
  var seen = initHashSet[(string, string)]()
  for row in rows:
    if row.kind != JObject or row.len != 7:
      raise newException(ValueError, "catalog shape")
    var app = App(id: required(row, "id"), action: required(row, "action"),
                  name: required(row, "name"), icon: safeIcon(required(row, "icon")),
                  executable: required(row, "executable"), filename: required(row, "filename"))
    let category = required(row, if raw: "categories" else: "category")
    if app.id.len == 0 or app.name.len == 0:
      raise newException(ValueError, "empty catalog identity")
    if app.id in ["labwc-tweaks.desktop", "labwc-tweaks-gtk.desktop"]: continue
    app.category = if raw: catalogCategory(app.id, category) else: category
    if app.category notin displayCategories:
      raise newException(ValueError, "invalid catalog category")
    let identity = (app.id, app.action)
    if identity in seen: raise newException(ValueError, "duplicate catalog identity")
    seen.incl(identity)
    app.folded = dpFold(app.name)
    result.add(app)
  result.sort(proc(a, b: App): int = cmp((a.folded, a.id, a.action), (b.folded, b.id, b.action)))

proc toRows(apps: seq[App]): JsonNode =
  result = newJArray()
  for app in apps:
    result.add(%*{"id": app.id, "action": app.action, "name": app.name,
                  "category": app.category, "icon": app.icon, "executable": app.executable,
                  "filename": app.filename})

proc appChoices(apps: seq[App], category: string, debug = ""): seq[Choice] =
  var selected: seq[(string, App)]
  var counts = initCountTable[string]()
  var icons = initTable[string, string]()
  for app in apps:
    let compat = compatExecutable(app.executable)
    if debug == "xwayland" and (not compat or app.action.len != 0): continue
    if debug.len != 0 and debug != "xwayland" and compat: continue
    icons[app.id] = app.icon
    if category.len != 0 and category != app.category: continue
    let name = displayText(app.name)
    counts.inc(name)
    selected.add((name, app))
  var used = initHashSet[string]()
  var suffixes = initTable[string, int]()
  for pair in selected:
    let app = pair[1]
    var label = pair[0]
    if counts[label] > 1 or label == back:
      label.add(" [" & displayText(app.id) & "]")
    let base = label
    var number = suffixes.getOrDefault(base, 2)
    while label == back or label in used:
      label = base & " (" & $number & ")"
      inc number
    suffixes[base] = number
    used.incl(label)
    result.add(Choice(label: label, icon: icons[app.id], id: app.id, action: app.action))

proc fixedChoices(labels: openArray[string]): seq[Choice] =
  for label in labels:
    result.add(Choice(label: label, icon: safeIcon(menuIcon(label))))

proc menuBytes(choices: seq[Choice]): string =
  if choices.len > maxApps + 1: raise newException(ValueError, "picker row bound")
  for item in choices:
    if validateUtf8(item.label) != -1:
      raise newException(ValueError, "picker UTF-8")
    for ch in item.label.runes:
      if dpControl(ch) or int(ch) in [0x2028, 0x2029]:
        raise newException(ValueError, "picker label controls")
    let row = item.label & "\0icon\x1f" & safeIcon(item.icon) & "\n"
    if result.len + row.len > maxMenu:
      raise newException(ValueError, "picker byte bound")
    result.add(row)

proc prepareEnvironment() =
  for key in ["GIO_LAUNCH_DESKTOP", "GIO_EXTRA_MODULES", "GIO_MODULE_DIR", "GI_TYPELIB_PATH"]:
    delEnv(key)
  if not getEnv("XDG_DATA_HOME").isAbsolute():
    var home = getEnv("HOME")
    if not home.isAbsolute(): home = dpHome()
    if not home.isAbsolute(): raise newException(ValueError, "account home unavailable")
    putEnv("XDG_DATA_HOME", home / ".local/share")
  var roots = getEnv("XDG_DATA_DIRS")
  if roots.len == 0: roots = localShare & ":" & systemShare
  var absolute: seq[string]
  for root in roots.split(':'):
    if root.isAbsolute() and root notin absolute: absolute.add(root)
  putEnv("XDG_DATA_DIRS", if absolute.len > 0: absolute.join(":") else: "__INSTALLER_PATH_DIR_DEV__/null")
  if not existsEnv("XDG_CURRENT_DESKTOP"): putEnv("XDG_CURRENT_DESKTOP", "labwc:wlroots")

proc overlay(runtime: string): bool =
  runtime == runtimePrefix & $getuid() and dpOverlay(runtime)

proc cacheKey(): JsonNode =
  result = newJArray()
  for name in ["XDG_DATA_HOME", "XDG_DATA_DIRS", "XDG_CURRENT_DESKTOP",
               "LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES", "PATH"]:
    result.add(%getEnv(name))
  var roots = @[getEnv("XDG_DATA_HOME")] & getEnv("XDG_DATA_DIRS").split(':')
  var seen = initHashSet[string]()
  for root in roots:
    if not root.isAbsolute() or root in seen: continue
    seen.incl(root)
    var m: DesktopMeta
    if dpMeta(root / "applications", m, true):
      for index in [0, 1, 7, 8]:
        if m[index] > uint64(high(BiggestInt)): return nil
      result.add(%*[root, BiggestInt(m[0]), BiggestInt(m[1]), BiggestInt(m[7]), BiggestInt(m[8])])
    else:
      result.add(%*[root, newJNull()])

proc discover(): seq[App] =
  when defined(mainUiContractTest):
    return normalize(parseJson(getEnv("MENU_FIXTURE_CATALOG")), true)
  else:
    if not dpExecutable(catalogWorker):
      raise newException(IOError, "native catalog unavailable")
    let response = dpRun(@[catalogWorker, "--catalog"], limit = maxCatalog, timeout = 10000)
    if response.status != 0 or dpCancel() != 0 or dpOutcomeUnknown():
      raise newException(IOError, "native catalog failed or cancelled")
    normalize(parseJson(response.output), true)

proc menuCatalog(runtime: string): seq[App] =
  if not dpPrivateDir(runtime): return discover()
  let key = cacheKey()
  if key == nil: return discover()
  let observed = dpNow()
  let path = runtime / cacheName
  var data: string
  if dpRead(path, getuid(), maxCache, data):
    try:
      let record = parseJson(data)
      if record.kind == JObject and record["version"].getInt() == 1 and
          record["key"] == key and record["observed"].kind == JInt and
          record["observed"].getBiggestInt() <= observed and
          record["observed"].getBiggestInt() > observed - 5000000000'i64 and key == cacheKey():
        return normalize(record["apps"], false)
    except CatchableError: discard
  result = discover()
  if key == cacheKey():
    let raw = $(%*{"version": 1, "key": key, "observed": observed, "apps": toRows(result)})
    if raw.len <= maxCache:
      discard dpAtomic(path, runtime / "labwc-main-menu-catalog.", raw)

proc refresh(runtime: string, active: bool) =
  if not dpPrivateDir(runtime) or
      markerRaw((runtime / "labwc-main-menu.pid").cstring, (if active: 1.cint else: 0.cint)) != 1:
    stderr.writeLine("labwc main menu: marker update failed")
  when not defined(mainUiContractTest):
    discard dpRun(@["__INSTALLER_PATH_DIR_USR__/bin/systemctl", "--user", "--quiet", "kill",
                    "--kill-whom=main", "--signal=RTMIN+8", "waybar.service"],
                  outputMode = 2, quiet = true, timeout = 1000)

proc choose(choices: seq[Choice], prompt: string): tuple[status: int, selected: int] =
  let data = menuBytes(choices)
  let had = existsEnv("LABWC_FUZZEL_MANAGED_ICONS")
  let previous = getEnv("LABWC_FUZZEL_MANAGED_ICONS")
  putEnv("LABWC_FUZZEL_MANAGED_ICONS", "0")
  defer:
    if had: putEnv("LABWC_FUZZEL_MANAGED_ICONS", previous)
    else: delEnv("LABWC_FUZZEL_MANAGED_ICONS")
  let executable = when defined(mainUiContractTest): getEnv("MENU_FIXTURE_PICKER") else: picker
  let response = dpRun(@[executable, "menu", "--dmenu", "--prompt", prompt & ": "],
                       input = data, inputMode = 1, limit = 4160)
  if dpOutcomeUnknown():
    stderr.writeLine("labwc main menu: picker outcome unknown; selection discarded")
    return (1, -1)
  if response.status == 1: return (0, -1)
  if response.status == 3 or (response.status >= 128 and dpCancel() > 0):
    return (response.status, -1)
  if response.status != 0:
    stderr.writeLine("labwc main menu: Fuzzel picker failed; status=" & $response.status)
    return (1, -1)
  var selected = response.output
  if selected.endsWith("\n"): selected.setLen(selected.len - 1)
  for i, choice in choices:
    if choice.label == selected: return (0, i)
  (0, -1)

proc runFixed(label: string, settings: bool): int =
  let command = fixedMenuAction(label, settings)
  if command.len == 0: return 1
  when defined(mainUiContractTest):
    stdout.writeLine($( %command ))
    return 0
  else:
    let status = dpRun(command, inputMode = 0, outputMode = 0).status
    if status == 0 or status == 3 or (status >= 128 and dpCancel() > 0): return status
    1

proc launch(id, action, debug, runtime: string, haveAction: bool): int =
  if overlay(runtime): return 0
  if id.len == 0 or id.len > 4096 or action.len > 4096 or
      validateUtf8(id) != -1 or validateUtf8(action) != -1 or
      '\0' in id or '\0' in action or '/' in id:
    return 1
  when defined(mainUiContractTest):
    stdout.writeLine($( %*{"id": id, "action": action, "debug": debug} ))
    return 0
  else:
    if not dpExecutable(launchWorker) or (haveAction and (action.len == 0 or '/' in action)):
      return 1
    var command = @[launchWorker, "--launch=" & id]
    if haveAction: command.add("--action=" & action)
    if debug.len > 0: command.add("--debug=" & debug)
    # A worker may have dispatched a GIO launch before its reply is lost.
    # Never replay a launch or execute an alternative implementation.
    dpRun(command, inputMode = 0, outputMode = 0, timeout = 20000).status

proc navigate(runtime, initial, debug: string): int =
  if not runtime.isAbsolute(): return 1
  let lease = menuLease(runtime.cstring)
  if lease == -2: return 3
  if lease < 0: return 1
  defer: discard posix.close(lease)
  refresh(runtime, true)
  defer:
    if dpOutcomeUnknown():
      stderr.writeLine("fatal: menu child outcome unknown; retained launcher marker")
    else:
      refresh(runtime, false)
  var start = initial
  let top = fixedChoices(topLabels)
  while true:
    var section: string
    if start.len > 0:
      section = start
      start = ""
    else:
      let selected = choose(top, "Main Menu")
      if selected.status != 0: return selected.status
      if selected.selected < 0: return 0
      section = top[selected.selected].label
    if fixedMenuAction(section, false).len > 0:
      let code = runFixed(section, false)
      if code != 0: return code
      if section in ["Computer Management", "Power"]: continue
      return 0
    var choices: seq[Choice]
    if section == "Desktop Settings":
      choices = fixedChoices(settingsLabels)
    else:
      let apps = menuCatalog(runtime)
      choices = appChoices(apps, if section == "Search Applications": "" else: section, debug)
    choices.add(Choice(label: back, icon: safeIcon(menuIcon(back))))
    let selected = choose(choices, if debug.len > 0: debugPrompt(debug) else: section)
    if selected.status != 0: return selected.status
    if selected.selected < 0: continue
    let item = choices[selected.selected]
    if item.label == back: continue
    if section == "Desktop Settings": return runFixed(item.label, true)
    let status = launch(item.id, item.action, debug, runtime, item.action.len > 0)
    return (if status == 0 or (status >= 128 and dpCancel() > 0): status else: 1)

proc parseRequest(args: seq[string], req: var Request): bool =
  var i = 0
  while i < args.len:
    let word = args[i]
    inc i
    if word == "--list" and not req.list: req.list = true
    elif word == "--search" and not req.search: req.search = true
    else:
      let equal = word.find('=')
      let option = if equal < 0: word else: word[0..<equal]
      if option notin ["--launch", "--action", "--debug"]: return false
      var value: string
      if equal >= 0: value = word[equal+1..^1]
      else:
        if i >= args.len or args[i].startsWith("-"): return false
        value = args[i]
        inc i
      case option
      of "--launch":
        if req.haveLaunch: return false
        req.haveLaunch = true; req.launch = value
      of "--action":
        if req.haveAction: return false
        req.haveAction = true; req.action = value
      of "--debug":
        if req.haveDebug or debugPrompt(value).len == 0: return false
        req.haveDebug = true; req.debug = value
      else: return false
  if ord(req.list) + ord(req.search) + ord(req.haveLaunch) > 1 or
      (req.haveAction and not req.haveLaunch): return false
  true

proc main(): int =
  when defined(mainUiContractTest):
    if paramCount() == 2 and paramStr(1) == "--quiet-reap-contract":
      # Fixture-only: no pipe wakeup or operation deadline can hide a lost
      # SIGCHLD. The outer isolated test runner owns a hard deadline.
      var remaining = 64
      while remaining > 0:
        dec remaining
        let response = dpRun(@["/usr/bin/python3", "-I", "-B", paramStr(2)],
                             inputMode = 2, outputMode = 2, timeout = 0)
        if response.status != 0 or dpOutcomeUnknown(): return 2
      return 0
    if paramCount() == 2 and paramStr(1) == "--transport-contract":
      let fixture = dpInput(3 * 1024 * 1024, 10000)
      if fixture.status != 0: return 2
      let value = parseJson(fixture.output)
      let response = dpRun(@["/usr/bin/python3", "-I", "-B", paramStr(2)],
        input = value["input"].getStr(), inputMode = 1, limit = value["limit"].getInt(),
        timeout = value["timeout"].getInt())
      stdout.writeLine($( %*{"status": response.status, "output": response.output,
                             "unknown": dpOutcomeUnknown()} ))
      return 0
    if paramCount() == 1 and paramStr(1) == "--contract":
      let input = dpInput(maxCatalog, 10000)
      if input.status != 0: return 2
      let fixture = parseJson(input.output)
      let apps = normalize(fixture["rows"], true)
      var choices = appChoices(apps, fixture["category"].getStr(), fixture["debug"].getStr())
      var labels = newJArray()
      for choice in choices:
        labels.add(%*[choice.label, choice.id, choice.action, choice.icon])
      stdout.writeLine($( %*{"apps": toRows(apps), "choices": labels} ))
      return 0
  if getuid() == 0 and geteuid() == 0 and paramCount() == 1 and paramStr(1) == "--installer-self-test":
    # Only fixed data; no filesystem, GIO discovery or command execution.
    let rows = %*[
      {"id":"a.desktop","action":"","name":"Back","categories":"Utility;","icon":"folder","executable":"a","filename":"/a"},
      {"id":"b.desktop","action":"","name":"Back","categories":"Utility;","icon":"relative/icon","executable":"b","filename":"/b"}]
    let apps = normalize(rows, true)
    let choices = appChoices(apps, "Utilities")
    if choices.len != 2 or choices[0].label != "Back [a.desktop]" or
        choices[1].label != "Back [b.desktop]" or choices[1].icon != defaultMenuIcon or
        fixedMenuAction("Power", false).len == 0 or menuBytes(choices).len == 0:
      return 2
    return 0
  if getuid() == 0 or getuid() != geteuid(): return 2
  if dpInit() != 0: return 2
  let args = commandLineParams()
  var request: Request
  if args == @["--help"] or args == @["-h"]:
    stdout.writeLine("Usage: labwc-main-menu [--list | --search | --launch DESKTOP_ID] [--action ACTION_ID] [--debug gtk|qt|electron|wayland-graphics|full|xwayland]")
    return 0
  if not parseRequest(args, request):
    stderr.writeLine("labwc-main-menu: invalid arguments; use --help")
    return 2
  let runtime = getEnv("XDG_RUNTIME_DIR")
  if overlay(runtime): return 0
  prepareEnvironment()
  if request.list:
    let data = $toRows(discover())
    if data.len > maxCatalog: return 2
    stdout.writeLine(data)
    return 0
  if request.haveLaunch: return launch(request.launch, request.action, request.debug, runtime, request.haveAction)
  navigate(runtime, if request.search or request.haveDebug: "Search Applications" else: "", request.debug)

try:
  let code = main()
  quit(code)
except CatchableError:
  stderr.writeLine("labwc main menu: native operation failed")
  quit(1)
