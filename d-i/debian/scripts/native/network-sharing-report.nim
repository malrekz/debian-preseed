## Read-only, on-demand NFS diagnostics. The service owns the deadline,
## UID/group and mount namespace; no NFS mount, socket, or subprocess is used.
import std/[json, os, posix, strutils, times]
import native_serialization, native_trusted_paths

const
  etcRoot = "__INSTALLER_PATH_DIR_ETC__"
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  sysRoot = "__INSTALLER_PATH_DIR_SYS__"
  reportRoot = "__INSTALLER_PATH_DIR_RUN__/network-sharing"
  clientRoot = procRoot & "/fs/nfsd/clients"
  maxClients = 128
  maxBytes = 8192
  maxEntries = 4096

{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

/* A kernel pseudo-file may report size zero. Bound actual bytes, not st_size. */
static int ns_read(int parent, const char *path, char *out, size_t cap) {
    int fd = openat(parent, path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? -2 : -1;
    struct stat s;
    size_t used = 0;
    int result = -1;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode)) goto done;
    while (used < cap) {
        ssize_t n = read(fd, out + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (!n) break;
        used += (size_t)n;
    }
    result = (int)used;
done:
    close(fd);
    return result;
}
static int ns_read_path(const char *path, char *out, size_t cap) {
    return ns_read(AT_FDCWD, path, out, cap);
}
static DIR *ns_open_clients(const char *path) {
    int fd = open(path, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return NULL;
    DIR *d = fdopendir(fd);
    if (!d) close(fd);
    return d;
}
/* Inspect a bounded directory stream, without trusting d_type or names. */
static int ns_next(DIR *d, char *name, size_t cap) {
    errno = 0;
    struct dirent *entry = readdir(d);
    if (!entry) return errno ? -1 : 0;
    size_t n = strlen(entry->d_name);
    if (n >= cap) return -1;
    memcpy(name, entry->d_name, n + 1);
    return 1;
}
static int ns_open_client(DIR *d, const char *name) {
    return openat(dirfd(d), name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
}
static int ns_close_clients(DIR *d) { return closedir(d); }
/* Publish in the already-owned RuntimeDirectory; no capability or chown is
 * needed because systemd sets the process group to the configured group. */
static int ns_publish(const char *path, const char *data, size_t len) {
    int d = open(path, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (d < 0) return -1;
    struct stat s, file;
    int fd = -1, result = -1, owned = 0;
    unsigned char random[16];
    char name[41] = ".report-";
    static const char hex[] = "0123456789abcdef";
    if (fstat(d, &s) || s.st_uid != 0 || s.st_gid != getegid() ||
        (s.st_mode & 0777) != 0750) goto done;
    if (getrandom(random, sizeof random, GRND_NONBLOCK) != sizeof random) goto done;
    for (size_t i = 0; i < sizeof random; ++i) {
        name[8+i*2] = hex[random[i] >> 4];
        name[9+i*2] = hex[random[i] & 15];
    }
    name[40] = 0;
    fd = openat(d, name, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0640);
    if (fd < 0) goto done;
    owned = 1;
    if (fchmod(fd, 0640) || fstat(fd, &file) || file.st_uid != 0 ||
        file.st_gid != s.st_gid || file.st_nlink != 1) goto done;
    size_t offset = 0;
    while (offset < len) {
        ssize_t n = write(fd, data + offset, len - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    if (fsync(fd)) goto done;
    if (close(fd)) { fd = -1; goto done; }
    fd = -1;
    if (renameat(d, name, d, "report.json")) goto done;
    owned = 0;
    if (fsync(d)) goto done;
    result = 0;
done:
    if (fd >= 0) close(fd);
    if (owned) unlinkat(d, name, 0);
    close(d);
    return result;
}
""".}
proc readPath(path: cstring; output: pointer; cap: csize_t): cint {.importc:"ns_read_path", nodecl.}
proc readAt(parent: cint; path: cstring; output: pointer; cap: csize_t): cint {.importc:"ns_read", nodecl.}
proc openClients(path: cstring): pointer {.importc:"ns_open_clients", nodecl.}
proc nextClient(directory: pointer; name: pointer; cap: csize_t): cint {.importc:"ns_next", nodecl.}
proc openClient(directory: pointer; name: cstring): cint {.importc:"ns_open_client", nodecl.}
proc closeClients(directory: pointer): cint {.importc:"ns_close_clients", nodecl.}
proc publishRaw(path, data: cstring; len: csize_t): cint {.importc:"ns_publish", nodecl.}

proc reject() {.noreturn.} =
  raise newException(ValueError, "invalid NFS report request or managed policy")

proc sanitize(data: string; limit: int): string =
  # Kernel client labels are untrusted. Keep ASCII printable text, LF and
  # TAB; replace control bytes and non-ASCII bytes, including bidi controls.
  result = newStringOfCap(min(data.len, limit) + 12)
  for i in 0..<min(data.len, limit):
    let c = data[i]
    result.add(if c in {'\n','\t',' '..'~'}: c else: '?')
  if data.len > limit: result.add("\n[truncated]")

proc diagnostic(path: string; parent = -1.cint): JsonNode =
  var data = newString(maxBytes + 1)
  let n = if parent < 0: readPath(path.cstring, addr data[0], csize_t(data.len))
          else: readAt(parent, path.cstring, addr data[0], csize_t(data.len))
  if n < 0: return %*{"unavailable": "kernel diagnostic unavailable"}
  data.setLen(int(n))
  %*{"value": sanitize(data, maxBytes)}

proc clients(directory: string): JsonNode =
  let handle = openClients(directory.cstring)
  var entries = newJArray()
  if handle == nil:
    return %*{"entries": entries, "unavailable": "kernel client directory unavailable"}
  defer: discard closeClients(handle)
  var name: array[256, char]
  var scanned = 0
  while scanned < maxEntries:
    inc scanned
    let n = nextClient(handle, addr name[0], csize_t(name.len))
    if n < 0: return %*{"entries": entries, "unavailable": "kernel client enumeration failed"}
    if n == 0: return %*{"entries": entries, "truncated": false}
    let id = $cast[cstring](addr name[0])
    if id.len == 0 or id.len > 20 or not id.allCharsInSet({'0'..'9'}): continue
    let fd = openClient(handle, id.cstring)
    if fd < 0: continue
    if entries.len >= maxClients:
      discard posix.close(fd)
      return %*{"entries": entries, "truncated": true}
    let item = diagnostic("info", fd)
    discard posix.close(fd)
    item["kernel_id"] = %id
    entries.add(item)
  %*{"entries": entries, "truncated": true}

proc modeMatches(label, policy: string): bool =
  var selected = ""
  for line in policy.splitLines():
    let fields = line.splitWhitespace()
    if fields.len == 0 or fields[0].startsWith("#"): continue
    if fields.len != 4: return false
    if fields[2] == "network-sharing":
      if selected.len != 0 or (fields[0] != "enforce" and fields[0] != "complain") or
          fields[1] != "required" or fields[3] != "-": return false
      selected = fields[0]
  selected.len > 0 and label.strip() == "network-sharing-report (" & selected & ")"

proc requireConfinement() =
  var data = newString(257)
  var n = readPath((procRoot & "/self/attr/apparmor/current").cstring, addr data[0], csize_t(data.len))
  if n == -2:
    n = readPath((procRoot & "/self/attr/current").cstring, addr data[0], csize_t(data.len))
  if n <= 0 or n > 256: reject()
  data.setLen(int(n))
  if not modeMatches(data, readTrustedFile(etcRoot, etcRoot & "/apparmor/modes.conf", 65536)):
    reject()

proc roleFlags(config: JsonNode): tuple[server, client: bool] =
  if config.kind != JObject or not config.hasKey("version") or config["version"].kind != JInt or
      config["version"].getInt() != 3: reject()
  if not config.hasKey("server_enabled") or config["server_enabled"].kind != JBool or
      not config.hasKey("client_enabled") or config["client_enabled"].kind != JBool: reject()
  (config["server_enabled"].getBool(), config["client_enabled"].getBool())

proc collect(config: JsonNode): JsonNode =
  let flags = roleFlags(config)
  let clientRecords = if flags.server: clients(clientRoot) else: %*{"disabled": true}
  result = %*{
    "version": 1, "created_utc": getTime().utc.format("yyyy-MM-dd'T'HH:mm:ss.ffffff") & "+00:00",
    "notice": "Kernel NFSv4 client records are not a live TCP connection count; records may survive a disconnection until lease expiry.",
    "server_enabled": flags.server, "client_enabled": flags.client, "client_records": clientRecords
  }
  for (label, path) in [
    ("server_protocol_versions", procRoot & "/fs/nfsd/versions"),
    ("server_threads", procRoot & "/fs/nfsd/threads"),
    ("client_rpc_statistics", procRoot & "/net/rpc/nfs"),
    ("server_rpc_statistics", procRoot & "/net/rpc/nfsd"),
    ("client_disable_idmapping", sysRoot & "/module/nfs/parameters/nfs4_disable_idmapping"),
    ("server_disable_idmapping", sysRoot & "/module/nfsd/parameters/nfs4_disable_idmapping")]:
    result[label] = diagnostic(path)

proc selfTest(): int =
  if not modeMatches("network-sharing-report (enforce)\n", "enforce required network-sharing -\n"): return 1
  if not modeMatches("network-sharing-report (complain)", "complain required network-sharing -\n"): return 1
  for policy in ["", "enforce required network-sharing -\nenforce required network-sharing -",
                 "enforce optional network-sharing -", "complain required network-sharing -"]:
    if modeMatches("network-sharing-report (enforce)", policy): return 1
  if sanitize("abc\x1b\xff\n", 6) != "abc??\n": return 1
  if sanitize("abcd", 3) != "abc\n[truncated]": return 1
  let flags = roleFlags(parseManagedJson("""{"version":3,"server_enabled":true,"client_enabled":false}""", 65536))
  if not flags.server or flags.client: return 1
  # Exercise EOF, escaped Unicode, signed integer extremes and duplicate
  # decoded keys in the shared bounded parser before any privileged action.
  let edge = parseManagedJson("""{"text":"\uD83D\uDE00","min":-9223372036854775808,"max":9223372036854775807}""", 256)
  if edge["text"].getStr() != "\xF0\x9F\x98\x80" or
      edge["min"].getBiggestInt() != low(BiggestInt) or
      edge["max"].getBiggestInt() != high(BiggestInt): return 1
  # Long literal spans, mixed escapes and exact byte limits exercise the
  # same string parser used by calendar, sandbox and private-display IPC.
  let longSpan=repeat("ab",4096)
  let escaped="\"" & longSpan & "\\uD83D\\uDE00\\n\\t\\u0000" & longSpan & "\""
  if parseManagedJson(escaped,escaped.len).getStr()!=
      longSpan & "\xF0\x9F\x98\x80\n\t\0" & longSpan:return 1
  if parseManagedJson("\"\"",2).getStr()!="":return 1
  for bad in ["\"" & longSpan & "\0\"", "\"" & longSpan & "\\uDC00\"",
              "\"" & longSpan & "\\", "\"" & longSpan]:
    var refused=false
    try:discard parseManagedJson(bad,bad.len)
    except ValueError:refused=true
    if not refused:return 1
  var overLimit=false
  try:discard parseManagedJson(escaped,escaped.len-1)
  except ValueError:overLimit=true
  if not overLimit:return 1
  if parseManagedJson("-0", 2).getBiggestInt() != 0 or
      parseManagedJson("0", 1).getBiggestInt() != 0 or
      parseManagedJson("9223372036854775806", 19).getBiggestInt() != high(BiggestInt) - 1 or
      parseManagedJson("-9223372036854775807", 20).getBiggestInt() != low(BiggestInt) + 1: return 1
  for malformed in ["-", "+1", "01", "-01", "0.0", "0e0", "-0E0",
                    "999999999999999999999999999999999999","""{"x":"\u12""", """{"x":"\uD800"}""",
                    """{"x":0,"\u0078":1}""", """{"x":1e2}""",
                    """{"x":9223372036854775808}""", """{"x":-9223372036854775809}""",
                    "{\"x\":\"\\"]:
    var rejected = false
    try: discard parseManagedJson(malformed, 256)
    except ValueError: rejected = true
    if not rejected: return 1
  for bad in ["{}", """{"version":3,"server_enabled":1,"client_enabled":false}""",
              """{"version":3,"server_enabled":true,"server_enabled":false,"client_enabled":false}"""]:
    var rejected = false
    try: discard roleFlags(parseManagedJson(bad, 65536))
    except ValueError: rejected = true
    if not rejected: return 1
  0

proc main(): int =
  if commandLineParams() == @["--installer-self-test"]: return selfTest()
  if paramCount() != 0 or getuid() != 0 or geteuid() != 0: return 1
  requireConfinement()
  let config = parseManagedJson(readTrustedFile(etcRoot, etcRoot & "/network-sharing/config.json", 65536), 65536)
  let output = $collect(config) & "\n"
  if output.len > 8 * 1024 * 1024 or publishRaw(reportRoot.cstring, output.cstring, csize_t(output.len)) != 0:
    reject()
  0

when isMainModule:
  try: quit(main())
  except CatchableError:
    stderr.writeLine("network-sharing-report: report unavailable or policy rejected")
    quit(1)
