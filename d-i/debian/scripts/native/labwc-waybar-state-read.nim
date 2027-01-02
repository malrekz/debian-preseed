# Bounded Waybar marker protocol. Compile the status reader separately from
# the writer: the read-only AppArmor domain never contains mutation code.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Waybar state target".}

import std/[json, os, posix, strutils]
when defined(waybarStateWriter):
  import desktop_picker_runtime
  # Fixed notification protocol; the installer renders the systemctl path.
  # No Python reference or generated command table is needed by this owner.
  const notifyButtons = ["notifications", "power", "taskview", "tomat", "wayscriber"]
  const notifyCommand = ["__INSTALLER_PATH_DIR_USR__/bin/systemctl", "--user",
                         "--quiet", "kill", "--kill-whom=main",
                         "--signal=RTMIN+8", "waybar.service"]

var noFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>"}: cint
var directoryFlag {.importc: "O_DIRECTORY", header: "<fcntl.h>"}: cint
var noFollowAt {.importc: "AT_SYMLINK_NOFOLLOW", header: "<fcntl.h>"}: cint
proc openRelative(fd: cint, name: cstring, flags: cint): cint
  {.importc: "openat", header: "<fcntl.h>".}
proc statRelative(fd: cint, name: cstring, info: var Stat, flags: cint): cint
  {.importc: "fstatat", header: "<sys/stat.h>".}
proc openDirectory(fd: cint): ptr DIR
  {.importc: "fdopendir", header: "<dirent.h>".}
proc closeRange(first, last: cuint, flags: cint): cint
  {.importc: "close_range", header: "<unistd.h>".}

const buttons = ["cpu", "memory", "notifications", "power", "storage",
                 "taskview", "tomat", "wayscriber"]

proc privateDirectory(fd: cint, uid: Uid): bool =
  var info: Stat
  fstat(fd, info) == 0 and S_ISDIR(info.st_mode) and info.st_uid == uid and
    (info.st_mode and Mode(0o7777)) == Mode(0o700)

proc same(a, b: Stat): bool =
  let am = a.st_mtim
  let bm = b.st_mtim
  let ac = a.st_ctim
  let bc = b.st_ctim
  a.st_dev == b.st_dev and a.st_ino == b.st_ino and a.st_mode == b.st_mode and
    a.st_uid == b.st_uid and a.st_nlink == b.st_nlink and a.st_size == b.st_size and
    int64(am.tv_sec) == int64(bm.tv_sec) and am.tv_nsec == bm.tv_nsec and
    int64(ac.tv_sec) == int64(bc.tv_sec) and ac.tv_nsec == bc.tv_nsec

proc readMarkerIdentity(dirfd: cint, name, button: string, uid: Uid,
                        identity: var Stat): bool =
  if name.len != button.len + 38 or not name.startsWith(button) or
      name[button.len] != '-' or not name.endsWith(".json"): return false
  let id = name[button.len+1..<button.len+33]
  for ch in id:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  let fd = openRelative(dirfd, name.cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK or noFollow)
  if fd < 0: return false
  defer: discard posix.close(fd)
  var before, after, current: Stat
  if fstat(fd, before) != 0 or not S_ISREG(before.st_mode) or
      before.st_uid != uid or before.st_nlink != 1 or
      (before.st_mode and Mode(0o7777)) != Mode(0o600) or
      before.st_size <= 0 or before.st_size > 4096: return false
  var buffer: array[4097, char]
  var used, attempts = 0
  while used < buffer.len:
    inc attempts
    if attempts > 128: return false
    let count = posix.read(fd, addr buffer[used], buffer.len - used)
    if count < 0:
      if osLastError() == OSErrorCode(EINTR): continue
      return false
    if count == 0: break
    used += count
  if int64(used) != int64(before.st_size) or fstat(fd, after) != 0 or
      statRelative(dirfd, name.cstring, current, noFollowAt) != 0 or
      not same(before, after) or not same(before, current): return false
  var raw = newString(used)
  copyMem(addr raw[0], addr buffer[0], used)
  for ch in raw:
    if ord(ch) > 127 or ch == '\0': return false
  # The writer emits a shallow object. Bound parser nesting before decoding,
  # respecting strings and escaped characters in account-controlled input.
  var nesting = 0
  var quoted, escaped = false
  for ch in raw:
    if quoted:
      if escaped: escaped = false
      elif ch == '\\': escaped = true
      elif ch == '"': quoted = false
    elif ch == '"': quoted = true
    elif ch in {'{', '['}: inc nesting
    elif ch in {'}', ']'}: dec nesting
    if nesting > 32 or nesting < 0: return false
  if quoted or nesting != 0: return false
  try:
    let data = parseJson(raw)
    if data.kind != JObject: return false
    for key in ["version", "button", "id", "uid"]:
      if not data.hasKey(key): return false
    let valid = data["version"].kind == JInt and data["version"].getBiggestInt() == 1 and
      data["button"].kind == JString and data["button"].getStr() == button and
      data["id"].kind == JString and data["id"].getStr() == id and
      data["uid"].kind == JInt and data["uid"].getBiggestInt() == int64(uid)
    if valid: identity = before
    return valid
  except CatchableError:
    return false

proc active(runtime, button: string, uid: Uid): bool =
  let flags = O_RDONLY or O_CLOEXEC or directoryFlag or noFollow
  let runtimeFd = posix.open(runtime.cstring, flags)
  if runtimeFd < 0: return false
  defer: discard posix.close(runtimeFd)
  if not privateDirectory(runtimeFd, uid): return false
  let fd = openRelative(runtimeFd, "labwc-waybar-state", flags)
  if fd < 0: return false
  if not privateDirectory(fd, uid):
    discard posix.close(fd)
    return false
  let directory = openDirectory(fd)
  if directory.isNil:
    discard posix.close(fd)
    return false
  defer: discard closedir(directory)
  # fdopendir owns fd. Keep all opens and metadata checks relative to it.
  var seen = 0
  while seen < 256:
    let entry = readdir(directory)
    if entry.isNil: break
    let name = $cast[cstring](addr entry[].d_name[0])
    if name in [".", ".."]: continue
    inc seen
    var identity: Stat
    if readMarkerIdentity(fd, name, button, uid, identity): return true
  return false

proc renderStatus(runtime, button: string, uid: Uid) =
  let isActive = active(runtime, button, uid)
  echo "{\"text\":\"\",\"class\":\"" & (if isActive: "active" else: "idle") &
       "\",\"tooltip\":\"" & button & (if isActive: " action is open" else: " action") & "\"}"

when defined(waybarStateWriter):
  {.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
/* Never replace an existing invocation. Repeated start is idempotent only
 * after the caller validates the already-published marker. */
static int ws_publish(int directory, const char *name, const char *data, size_t length) {
    char temporary[128];
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        unsigned char entropy[16];
        char hex[33];
        if (getrandom(entropy, sizeof entropy, GRND_NONBLOCK) != sizeof entropy) return -1;
        for (size_t i = 0; i < sizeof entropy; ++i) {
            hex[2*i] = "0123456789abcdef"[entropy[i] >> 4];
            hex[2*i+1] = "0123456789abcdef"[entropy[i] & 15];
        }
        hex[32] = 0;
        int n = snprintf(temporary, sizeof temporary, ".%s.%s.tmp", name, hex);
        if (n < 0 || (size_t)n >= sizeof temporary) return -1;
        int fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL |
                        O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0 && errno == EEXIST) continue;
        if (fd < 0) return -1;
        size_t used = 0;
        unsigned interruptions = 0;
        while (used < length) {
            ssize_t count = write(fd, data + used, length - used);
            if (count < 0 && errno == EINTR && ++interruptions <= 64) continue;
            if (count <= 0) break;
            interruptions = 0;
            used += (size_t)count;
        }
        int closed = close(fd);
        int result = -1;
        if (used == length && !closed) {
            if (renameat2(directory, temporary, directory, name, RENAME_NOREPLACE) == 0) return 0;
            if (errno == EEXIST) result = 1;
        }
        if (unlinkat(directory, temporary, 0) != 0) return -1;
        return result;
    }
    return -1;
}
""".}
  proc publishRaw(fd: cint, name, data: cstring, length: csize_t): cint
    {.importc: "ws_publish", nodecl.}
  proc mkdirRelative(fd: cint, name: cstring, mode: Mode): cint
    {.importc: "mkdirat", header: "<sys/stat.h>".}
  proc unlinkRelative(fd: cint, name: cstring, flags: cint): cint
    {.importc: "unlinkat", header: "<unistd.h>".}

  proc validInvocation(value: string): bool =
    if value.len != 32: return false
    for ch in value:
      if ch notin {'0'..'9', 'a'..'f'}: return false
    return true

  proc notify(button: string) =
    if button in notifyButtons:
      # Same advisory user-manager request as the reference. The supervisor
      # bounds transport, exact child reaping and cancellation; no retries.
      discard dpRun(@notifyCommand, inputMode = 2, outputMode = 2,
                    quiet = true, timeout = 1000)

  proc mutate(runtime, action, button, invocation: string, uid: Uid): bool =
    let flags = O_RDONLY or O_CLOEXEC or directoryFlag or noFollow
    let runtimeFd = posix.open(runtime.cstring, flags)
    if runtimeFd < 0: return false
    defer: discard posix.close(runtimeFd)
    if not privateDirectory(runtimeFd, uid): return false
    if action == "start":
      if mkdirRelative(runtimeFd, "labwc-waybar-state", Mode(0o700)) != 0 and
          osLastError() != OSErrorCode(EEXIST): return false
    let fd = openRelative(runtimeFd, "labwc-waybar-state", flags)
    if fd < 0:
      return action == "cleanup" and osLastError() == OSErrorCode(ENOENT)
    defer: discard posix.close(fd)
    if not privateDirectory(fd, uid): return false
    let name = button & "-" & invocation & ".json"
    var identity, current: Stat
    if action == "start":
      let data = $(%*{"version": 1, "button": button, "id": invocation,
                      "uid": int64(uid), "pid": int64(getpid())}) & "\n"
      let published = publishRaw(fd, name.cstring, data.cstring, csize_t(data.len))
      if published < 0: return false
      if published == 1 and not readMarkerIdentity(fd, name, button, uid, identity):
        return false
    else:
      if statRelative(fd, name.cstring, current, noFollowAt) != 0:
        return osLastError() == OSErrorCode(ENOENT)
      if not readMarkerIdentity(fd, name, button, uid, identity) or
          statRelative(fd, name.cstring, current, noFollowAt) != 0 or
          not same(identity, current): return false
      if unlinkRelative(fd, name.cstring, 0) != 0: return false
    notify(button)
    return true

  proc main() =
    let uid = getuid()
    var runtime: string
    var args = commandLineParams()
    when defined(waybarStateWriterContractTest):
      if args.len < 2: quit(1)
      runtime = args[0]
      args.delete(0)
    else:
      if uid == 0 or geteuid() != uid or getEnv("LABWC_SESSION_OWNER") != "desktop": quit(1)
      runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
    if args.len < 2 or args[1] notin buttons: quit(1)
    if closeRange(3.cuint, high(cuint), 0.cint) != 0: quit(1)
    if args[0] == "status" and args.len == 2:
      renderStatus(runtime, args[1], uid)
      return
    if args.len != 3 or args[0] notin ["start", "cleanup"] or not validInvocation(args[2]):
      quit(1)
    discard umask(Mode(0o077))
    if not mutate(runtime, args[0], args[1], args[2], uid):
      stderr.writeLine("labwc-waybar-state: unsafe or unavailable marker")
      quit(1)
else:
  proc main() =
    let uid = getuid()
    var runtime, button: string
    when defined(waybarStateContractTest):
      # Test binary only: synthetic private directory, no production authority.
      if paramCount() != 2: quit(1)
      runtime = paramStr(1)
      button = paramStr(2)
    else:
      if paramCount() != 1 or uid == 0 or geteuid() != uid or
          getEnv("LABWC_SESSION_OWNER") != "desktop": quit(1)
      runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
      button = paramStr(1)
    if button notin buttons: quit(1)
    if closeRange(3.cuint, high(cuint), 0.cint) != 0: quit(1)
    renderStatus(runtime, button, uid)

when isMainModule:
  main()
