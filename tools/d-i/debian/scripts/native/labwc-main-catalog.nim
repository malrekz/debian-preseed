# Two separately built GIO workers: read-only catalog and exact desktop ID
# launch. The catalog build contains no launch code. Both use GIO's effective
# desktop precedence and visibility; neither parses Exec into shell commands.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native desktop catalog target".}
import std/[os, posix, unicode]
when defined(mainLaunch):
  import std/strutils
else:
  import std/[json, sets]

{.emit: """
#include <gio/gio.h>
#include <gio/gdesktopappinfo.h>
#include <fcntl.h>
#include <locale.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <string.h>
#include <sys/random.h>

/* Let the system headers own GObject casts and const-qualified APIs. */
static int catalog_visible(void *item) {
    if (!G_IS_DESKTOP_APP_INFO(item)) return 0;
    GDesktopAppInfo *app = G_DESKTOP_APP_INFO(item);
    gchar *type = g_desktop_app_info_get_string(app, "Type");
    int show = type && !strcmp(type, "Application") &&
        !g_desktop_app_info_get_is_hidden(app) &&
        g_app_info_should_show(G_APP_INFO(app));
    g_free(type);
    return show;
}
static char *catalog_field(void *item, int field) {
    GDesktopAppInfo *app = G_DESKTOP_APP_INFO(item);
    switch (field) {
    case 0: return (char *)g_app_info_get_id(G_APP_INFO(app));
    case 1: return (char *)g_app_info_get_display_name(G_APP_INFO(app));
    case 2: return (char *)g_desktop_app_info_get_categories(app);
    case 3: return (char *)g_app_info_get_executable(G_APP_INFO(app));
    case 4: return (char *)g_desktop_app_info_get_filename(app);
    default: return NULL;
    }
}
static char *catalog_icon(void *item) {
    return g_desktop_app_info_get_string(G_DESKTOP_APP_INFO(item), "Icon");
}
/* Expose one borrowed, immutable string at a time. The cast bridges
 * Nim's cstring ABI; the consumer copies it and never writes through it. */
static char *catalog_action_at(void *item, unsigned int index) {
    const char *const *actions = g_desktop_app_info_list_actions(G_DESKTOP_APP_INFO(item));
    return actions ? (char *)actions[index] : NULL;
}
static char *catalog_action_name(void *item, const char *name) {
    return g_desktop_app_info_get_action_name(G_DESKTOP_APP_INFO(item), name);
}
static GList *catalog_list(void) { return g_app_info_get_all(); }
static void *catalog_item(GList *node) { return node->data; }
static GList *catalog_next(GList *node) { return node->next; }
static void catalog_release(GList *head) { g_list_free_full(head, g_object_unref); }
static void catalog_locale(void) {
    if (!setlocale(LC_ALL, "")) setlocale(LC_ALL, "C.UTF-8");
}
/* Read the same effective desktop file as the reference KeyFile path.
 * Regular-file and byte bounds also prevent FIFO/device reads. A desktop
 * entry symlink remains eligible, as it is in GIO and the reference. */
static GKeyFile *catalog_keyfile(const char *path) {
    const size_t limit = 1048576;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)limit) {
        close(fd); return NULL;
    }
    gchar *data = g_malloc(limit + 1);
    size_t used = 0;
    int ok = 1;
    unsigned interruptions = 0;
    while (used <= limit) {
        ssize_t n = read(fd, data + used, limit + 1 - used);
        if (n < 0) {
            if (errno == EINTR && ++interruptions <= 64) continue;
            ok = 0; break;
        }
        interruptions = 0;
        if (!n) break;
        used += (size_t)n;
    }
    if (close(fd)) ok = 0;
    GKeyFile *result = NULL;
    if (ok && used <= limit && !memchr(data, 0, used) &&
        g_utf8_validate(data, (gssize)used, NULL)) {
        result = g_key_file_new();
        if (!g_key_file_load_from_data(result, data, used, G_KEY_FILE_KEEP_TRANSLATIONS, NULL)) {
            g_key_file_free(result); result = NULL;
        }
    }
    g_free(data);
    return result;
}
static int catalog_nonblank(GKeyFile *file, const char *group, const char *key) {
    gchar *value = g_key_file_get_string(file, group, key, NULL);
    int ok = 0;
    if (value && g_utf8_validate(value, -1, NULL)) {
        for (const gchar *p = value; *p; p = g_utf8_next_char(p)) {
            gunichar c = g_utf8_get_char(p);
            /* Python str.strip also treats U+001C..001F as whitespace. */
            if (!g_unichar_isspace(c) && c != 0x85 && !(c >= 0x1c && c <= 0x1f)) {
                ok = 1; break;
            }
        }
    }
    g_free(value);
    return ok;
}
static int catalog_action_valid(GKeyFile *file, const char *group) {
    return catalog_nonblank(file, group, "Name") &&
           catalog_nonblank(file, group, "Exec");
}
""".}
when defined(mainLaunch):
  {.emit: """
/* Only the separately compiled launch worker includes these APIs. */
static int launch_nonce(char *out) {
    unsigned char bytes[12];
    if (getrandom(bytes, sizeof bytes, GRND_NONBLOCK) != sizeof bytes) return 0;
    for (size_t i = 0; i < sizeof bytes; ++i) {
        out[2*i] = "0123456789abcdef"[bytes[i] >> 4];
        out[2*i+1] = "0123456789abcdef"[bytes[i] & 15];
    }
    out[24] = 0;
    return 1;
}
static int launch_debug(char **argv) {
    gint status = 0;
    GError *error = NULL;
    gboolean ok = g_spawn_sync(NULL, argv, NULL, 0, NULL, NULL,
                               NULL, NULL, &status, &error);
    if (error) g_error_free(error);
    return ok && g_spawn_check_wait_status(status, NULL);
}
static void *launch_lookup(const char *id) {
    return g_desktop_app_info_new(id);
}
static void launch_release(void *app) { g_object_unref(app); }
static int launch_selected(void *item, const char *action) {
    GAppLaunchContext *context = g_app_launch_context_new();
    int ok = 1;
    if (action) {
        /* GIO exposes no synchronous success result for Desktop Actions.
         * Never retry a dispatched action on the basis of missing output. */
        g_desktop_app_info_launch_action(G_DESKTOP_APP_INFO(item), action, context);
    } else {
        GError *error = NULL;
        ok = g_app_info_launch(G_APP_INFO(item), NULL, context, &error);
        if (error) g_error_free(error);
    }
    g_object_unref(context);
    return ok;
}
""".}
  proc launchNonce(output: cstring): cint {.importc: "launch_nonce", nodecl.}
  proc launchDebug(argv: cstringArray): cint {.importc: "launch_debug", nodecl.}
  proc launchLookup(id: cstring): pointer {.importc: "launch_lookup", nodecl.}
  proc launchRelease(item: pointer) {.importc: "launch_release", nodecl.}
  proc launchSelected(item: pointer, action: cstring): cint {.importc: "launch_selected", nodecl.}

proc catalogVisible(item: pointer): cint {.importc: "catalog_visible", nodecl.}
proc catalogField(item: pointer, field: cint): cstring {.importc: "catalog_field", nodecl.}
when not defined(mainLaunch):
  proc catalogIcon(item: pointer): cstring {.importc: "catalog_icon", nodecl.}

proc catalogActionAt(item: pointer, index: cuint): cstring {.importc: "catalog_action_at", nodecl.}
when not defined(mainLaunch):
  proc catalogActionName(item: pointer, name: cstring): cstring {.importc: "catalog_action_name", nodecl.}
  proc catalogList(): pointer {.importc: "catalog_list", nodecl.}
  proc catalogItem(node: pointer): pointer {.importc: "catalog_item", nodecl.}
  proc catalogNext(node: pointer): pointer {.importc: "catalog_next", nodecl.}
  proc catalogRelease(head: pointer) {.importc: "catalog_release", nodecl.}

proc catalogLocale() {.importc: "catalog_locale", nodecl.}
proc catalogKeyfile(path: cstring): pointer {.importc: "catalog_keyfile", nodecl.}
proc catalogActionValid(file: pointer, group: cstring): cint {.importc: "catalog_action_valid", nodecl.}
when not defined(mainLaunch):
  proc g_free(value: pointer) {.importc, header: "<glib.h>".}

proc g_key_file_free(value: pointer) {.importc, header: "<glib.h>".}
proc strnlen(value: cstring, limit: csize_t): csize_t {.importc, header: "<string.h>".}

const MaxRows = 4096
when not defined(mainLaunch):
  const MaxOutput = 8 * 1024 * 1024

proc field(value: cstring): string =
  if value == nil: return ""
  if strnlen(value, 4097) > 4096: raise newException(ValueError, "catalog field bound")
  result = $value
  if validateUtf8(result) != -1: raise newException(ValueError, "catalog UTF-8")

when not defined(mainLaunch):
  proc ownedField(value: cstring): string =
    defer: g_free(value)
    result = field(value)

  proc appendRow(output: var string, count: var int, id, action, name, categories,
                 icon, executable, filename: string) =
    if count >= MaxRows or name.len > 4096:
      raise newException(ValueError, "catalog row bound")
    let row = $(%*{"id": id, "action": action, "name": name, "categories": categories,
                   "icon": icon, "executable": executable, "filename": filename})
    if output.len + row.len + 3 > MaxOutput:
      raise newException(ValueError, "catalog output bound")
    if count != 0: output.add(',')
    output.add(row)
    inc count

  proc collectApp(item: pointer, output: var string, count: var int) =
    if catalogVisible(item) == 0: return
    let id = field(catalogField(item, 0))
    if id.len == 0 or id in ["labwc-tweaks.desktop", "labwc-tweaks-gtk.desktop"]: return
    var name = field(catalogField(item, 1))
    if name.len == 0: name = id
    let categories = field(catalogField(item, 2))
    let executable = field(catalogField(item, 3))
    let filename = field(catalogField(item, 4))
    let icon = ownedField(catalogIcon(item))
    var unique = initHashSet[string]()
    var ids: seq[string]
    var i = 0
    while true:
      let borrowed = catalogActionAt(item, cuint(i))
      if borrowed == nil: break
      if i >= MaxRows: raise newException(ValueError, "catalog action bound")
      let action = field(borrowed)
      if action notin unique:
        unique.incl(action)
        ids.add(action)
      inc i
    if count + 1 + ids.len > MaxRows: raise newException(ValueError, "catalog row bound")
    appendRow(output, count, id, "", name, categories, icon, executable, filename)
    if ids.len > 0:
      let keyfile = catalogKeyfile(filename.cstring)
      if keyfile == nil: raise newException(ValueError, "invalid effective desktop entry")
      defer: g_key_file_free(keyfile)
      for action in ids:
        if action.len == 0: continue
        let group = "Desktop Action " & action
        if catalogActionValid(keyfile, group.cstring) == 0: continue
        var label = ownedField(catalogActionName(item, action.cstring))
        if label.len == 0: label = action
        appendRow(output, count, id, action, name & " — " & label, categories,
                  icon, executable, filename)

proc prepareEnvironment() =
  for key in ["GIO_LAUNCH_DESKTOP", "GIO_EXTRA_MODULES", "GIO_MODULE_DIR", "GI_TYPELIB_PATH"]:
    delEnv(key)
  catalogLocale()

when defined(mainLaunch):
  proc identity(value: string): bool =
    value.len > 0 and value.len <= 4096 and validateUtf8(value) == -1 and
      '/' notin value and '\0' notin value

  proc debugAllowed(mode, executable: string): bool =
    if mode notin ["gtk", "qt", "electron", "wayland-graphics", "full", "xwayland"]:
      return false
    if mode != "xwayland": return true
    false # Private-display diagnostics are admitted by the session owner, not the menu.

  proc diagnosticLabel(value: string): bool =
    if value.len == 0 or value.len > 1024 or validateUtf8(value) != -1: return false
    for ch in value:
      if ord(ch) < 32 or ord(ch) == 127: return false
    not value.startsWith("-")

  proc startDebug(id, mode, executable: string): bool =
    if not debugAllowed(mode, executable) or not diagnosticLabel(id) or not diagnosticLabel(executable):
      return false
    var nonce = newString(25)
    if launchNonce(cast[cstring](addr nonce[0])) == 0: return false
    nonce.setLen(24)
    for name in ["LABWC_DEBUG_PROFILE", "LABWC_DEBUG_SESSION", "LABWC_DEBUG_DESKTOP_ID",
                 "LABWC_DEBUG_EXECUTABLE", "LABWC_DEBUG_LOG_IDENTIFIER"]:
      delEnv(name)
    putEnv("LABWC_DEBUG_PROFILE", mode)
    putEnv("LABWC_DEBUG_SESSION", nonce)
    putEnv("LABWC_DEBUG_DESKTOP_ID", id)
    putEnv("LABWC_DEBUG_EXECUTABLE", executable)
    # GLib owns fork/reaping; timeout owns the bounded admission process only.
    # Collector and viewer lifetimes remain with their existing owners.
    let argv = allocCStringArray(@["__INSTALLER_PATH_DIR_USR__/bin/timeout",
      "--foreground", "--kill-after=1s", "10s",
      "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session",
      "start", nonce, mode, id, executable])
    defer: deallocCStringArray(argv)
    if launchDebug(argv) == 0: return false
    stdout.writeLine("desktop debug session mode=" & mode & " application=" & id &
                     " correlation=labwc-debug-" & nonce)
    true

  proc main(): int =
    if getuid() == 0 or getuid() != geteuid() or paramCount() notin [1, 2, 3]:
      return 2
    let arg = paramStr(1)
    if not arg.startsWith("--launch="): return 2
    let id = arg["--launch=".len..^1]
    if not identity(id): return 2
    var action, debug: string
    for i in 2..paramCount():
      let option = paramStr(i)
      if option.startsWith("--action=") and action.len == 0:
        action = option["--action=".len..^1]
        if not identity(action): return 2
      elif option.startsWith("--debug=") and debug.len == 0:
        debug = option["--debug=".len..^1]
        if debug notin ["gtk", "qt", "electron", "wayland-graphics", "full", "xwayland"]: return 2
      else: return 2
    prepareEnvironment()
    let item = launchLookup(id.cstring)
    if item == nil: return 1
    defer: launchRelease(item)
    if catalogVisible(item) == 0 or field(catalogField(item, 0)) != id:
      return 1
    if action.len > 0:
      var advertised = false
      for i in 0..MaxRows:
        let candidate = catalogActionAt(item, cuint(i))
        if candidate == nil: break
        if i >= MaxRows: return 1
        if field(candidate) == action: advertised = true
      if not advertised: return 1
      let filename = field(catalogField(item, 4))
      let keyfile = catalogKeyfile(filename.cstring)
      if keyfile == nil: return 1
      defer: g_key_file_free(keyfile)
      let group = "Desktop Action " & action
      if catalogActionValid(keyfile, group.cstring) == 0: return 1
    if debug.len > 0 and not startDebug(id, debug, field(catalogField(item, 3))):
      stderr.writeLine("native desktop diagnostic admission failed")
      return 1
    return (if launchSelected(item, if action.len > 0: action.cstring else: nil) != 0: 0 else: 1)
else:
  proc main(): int =
    if paramCount() != 1 or paramStr(1) != "--catalog" or getuid() == 0 or getuid() != geteuid():
      return 2
    prepareEnvironment()
    let head = catalogList()
    defer: catalogRelease(head)
    var output = "["
    var count = 0
    var node = head
    var visited = 0
    while node != nil:
      inc visited
      if visited > 65536: return 2
      collectApp(catalogItem(node), output, count)
      node = catalogNext(node)
    output.add(']')
    stdout.writeLine(output)
    return 0

try:
  quit(main())
except CatchableError:
  stderr.writeLine("native desktop operation failed")
  quit(2)
