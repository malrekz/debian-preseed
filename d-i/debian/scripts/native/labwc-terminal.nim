# Standalone terminal selection and literal argv handoff. The managed
# application service still owns the terminal, namespace and PTY lifecycle.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native terminal target".}

import std/[os, posix, strutils]
import desktop_picker_runtime
# Fixed executable interfaces and runtime paths. The shared installer renderer
# materializes target roots in this source; no reference launcher is required.
const
  terminalPolicy = "__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"
  terminalOwner = "__INSTALLER_PATH_DIR_USR__"
  terminalDelegate = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  terminalMicro = "__INSTALLER_PATH_DIR_USR__/bin/micro"
  terminalNmtui = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/nmtui"
  terminalEnv = "__INSTALLER_PATH_DIR_USR_BIN__/env"
  terminalKeys = ["LABWC_TERMINAL_PRIMARY", "LABWC_TERMINAL_FALLBACK"]
  terminalBtop = [["~/.config/btop/btop-cpu.conf", "cpu"],
                  ["~/.config/btop/btop-memory.conf", "memory"]]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
/* Descriptor-relative traversal; never follow a substituted notes directory. */
static int terminal_notes(const char *home) {
    const char *names[] = {"Syncthing", "micro"};
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(home, flags);
    if (fd < 0) return -1;
    struct stat s;
    if (fstat(fd, &s) || s.st_uid != geteuid()) { close(fd); return -1; }
    for (unsigned i = 0; i < 2; ++i) {
        if (mkdirat(fd, names[i], 0700) && errno != EEXIST) { close(fd); return -1; }
        int child = openat(fd, names[i], flags);
        if (child < 0) { close(fd); return -1; }
        if (fstat(child, &s) || s.st_uid != geteuid()) {
            close(child); close(fd); return -1;
        }
        close(fd);
        fd = child;
    }
    int rc = fchdir(fd);
    close(fd);
    return rc;
}
""".}
proc enterNotes(home: cstring): cint {.importc: "terminal_notes", nodecl.}
proc closeRange(first, last: cuint, flags: cint): cint
  {.importc: "close_range", header: "<unistd.h>".}

proc policy(): array[2, string] =
  for i, key in terminalKeys: result[i] = getEnv(key)
  var meta, anchor: DesktopMeta
  if not dpMeta(terminalPolicy, meta):
    if osLastError() == OSErrorCode(ENOENT): return
    raise newException(IOError, "installed desktop policy unavailable")
  if not dpMeta(terminalOwner, anchor) or
      (anchor[2] and 0o170000'u64) != 0o040000'u64 or
      (anchor[2] and 0o022'u64) != 0 or anchor[4] > uint64(high(cint)):
    raise newException(ValueError, "unsafe system-owner anchor")
  var data: string
  if not dpRead(terminalPolicy, Uid(anchor[3]), 262144, data,
                exact = 0, forbidden = 0o022, group = int(anchor[4])):
    raise newException(ValueError, "unsafe installed desktop policy")
  var seen: array[2, bool]
  for line in dpSettingsLines(data):
    let equal = line.find('=')
    if equal < 0: continue
    for i, key in terminalKeys:
      if line[0..<equal] != key: continue
      if seen[i]: raise newException(ValueError, "duplicate terminal policy selector")
      result[i] = dpLiteralWord(line[equal+1..^1], comments = false)
      seen[i] = true

proc basename(path: string): string =
  extractFilename(path.strip(leading = false, chars = {'/'}))

proc executable(path: string): bool =
  var info: DesktopMeta
  dpMeta(path, info, follow = true) and (info[2] and 0o170000'u64) == 0o100000'u64 and
    posix.access(path.cstring, X_OK) == 0

proc available(name: string): bool =
  if '/' in name: return executable(name)
  let search = getEnv("PATH", "/bin:/usr/bin")
  if search.len == 0: return false
  for directory in search.split(':'):
    let path = if directory.len == 0: name else: directory / name
    if executable(path): return true
  return false

proc main() =
  putEnv("PYTHONDONTWRITEBYTECODE", "1")
  var locale = getEnv("LC_ALL")
  if locale.len == 0: locale = getEnv("LC_CTYPE")
  if locale.len == 0: locale = getEnv("LANG")
  if locale in ["", "C", "POSIX"]:
    putEnv("LANG", "C.UTF-8")
    putEnv("LC_ALL", "C.UTF-8")
  # Reject an impossible execute request before touching policy or state.
  # The release admission probe uses this existing invalid invocation.
  var args = commandLineParams()
  if args.len == 1 and args[0] in ["-e", "--execute"]:
    raise newException(ValueError, "labwc-terminal requires a command after execute")
  let settings = policy()
  let home = getEnv("HOME")
  if args.len > 0 and args[0] == "--micro":
    args.delete(0)
    if args.len == 0:
      if not home.isAbsolute() or enterNotes(home.cstring) != 0:
        raise newException(ValueError, "unsafe notes directory")
    args = @["-e", terminalMicro] & args
  let title = getEnv("LABWC_TERMINAL_TITLE")
  if title.len > 64:
    raise newException(ValueError, "invalid managed terminal title")
  for ch in title:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','.','-'}:
      raise newException(ValueError, "invalid managed terminal title")
  let execute = args.len > 0 and args[0] in ["-e", "--execute"]
  if execute:
    args.delete(0)
    if args.len == 0: raise newException(ValueError, "missing terminal command")
  if execute and args == @["nmtui"]: args = @[terminalNmtui]
  if args.len >= 3 and args[0] == "btop" and args[1] == "--config":
    for item in terminalBtop:
      if args[2] != item[0]: continue
      if args.len != 3 or not home.isAbsolute():
        raise newException(ValueError, "invalid fixed btop profile invocation")
      args = @[terminalEnv, "XDG_CONFIG_HOME=" & home & "/.config/btop/profiles/" & item[1], "btop"]
      break
  let candidates = [if settings[0].len == 0: "foot" else: settings[0],
                    if settings[1].len == 0: "kitty" else: settings[1],
                    "foot", "kitty", "terminal-emulator"]
  var seen: seq[string]
  for candidate in candidates:
    let terminal = if basename(candidate) in ["foot", "footclient"]: "foot" else: candidate
    if terminal in seen: continue
    seen.add(terminal)
    if not available(terminal): continue
    var command = @[terminalDelegate, "--internal-generic", "wayland", "auto", "--", terminal]
    if title.len != 0: command.add(@["--title", title])
    if execute and basename(terminal) != "kitty": command.add("-e")
    command.add(args)
    if closeRange(3.cuint, high(cuint), 0.cint) != 0:
      raise newException(IOError, "cannot close inherited terminal descriptors")
    let argv = allocCStringArray(command)
    discard posix.execv(terminalDelegate.cstring, argv)
    deallocCStringArray(argv)
    raise newException(IOError, "managed terminal delegate unavailable")
  raise newException(ValueError, "no supported terminal is installed")

when isMainModule:
  try:
    main()
  except CatchableError as exc:
    stderr.writeLine("fatal: " & exc.msg)
    quit(1)
