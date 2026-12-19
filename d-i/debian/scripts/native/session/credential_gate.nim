## Fixed user-manager primary GPG admission transaction.
## The proof service (not this caller) still owns decryption and pinentry.
import std/strutils
import native_child_process, native_trusted_paths

type CredentialPaths* = object
  manager*, control*, proof*, ownerAnchor*, runtimeRoot*, path*: string

{.emit: """
#include <errno.h>
#include <stdint.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
static int credential_random(void *out,size_t cap) {
    size_t used=0;
    while (used<cap) {
        ssize_t n=getrandom((char *)out+used,cap-used,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        used+=(size_t)n;
    }
    return 0;
}
static int credential_executable(const char *path,uint32_t owner) {
    struct stat s;
    return !lstat(path,&s) && S_ISREG(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&0022) && !access(path,X_OK);
}
""".}
proc randomRaw(output: pointer; cap: csize_t): cint
  {.importc: "credential_random", nodecl.}
proc executableRaw(path: cstring; owner: uint32): cint
  {.importc: "credential_executable", nodecl.}

proc credentialUnit*(): string =
  var random: array[16,uint8]
  if randomRaw(addr random[0], csize_t(random.len)) != 0:
    raise newException(IOError, "cannot allocate credential unit identity")
  result = "labwc-primary-gpg-"
  const hex = "0123456789abcdef"
  for value in random:
    result.add(hex[int(value shr 4)])
    result.add(hex[int(value and 15)])
  result.add(".service")

proc validUnit(unit: string): bool =
  const prefix = "labwc-primary-gpg-"
  const suffix = ".service"
  if unit.len != prefix.len+32+suffix.len or not unit.startsWith(prefix) or
      not unit.endsWith(suffix): return false
  for ch in unit[prefix.len..<prefix.len+32]:
    if ch notin {'0'..'9','a'..'f'}: return false
  true

proc credentialCommand*(paths: CredentialPaths; unit: string): seq[string] =
  if not validUnit(unit): raise newException(ValueError, "invalid credential unit identity")
  @[paths.manager, "--user", "--quiet", "--wait", "--collect", "--pipe",
    "--service-type=exec", "--expand-environment=no", "--slice=app.slice",
    "--unit=" & unit, "--property=Requisite=labwc-session.target",
    "--property=Requires=gpg-agent.socket",
    "--property=After=labwc-session.target gpg-agent.socket",
    "--property=PartOf=labwc-session.target", "--property=PrivateUsers=no",
    "--property=KillMode=control-group", "--property=RuntimeMaxSec=125s",
    "--property=TimeoutStopSec=3s", "--property=LimitCORE=0", "--property=UMask=0077",
    "--", paths.proof]

proc credentialEnvironment*(paths: CredentialPaths; uid: uint32): seq[string] =
  let runtime = paths.runtimeRoot & "/" & $uid
  @["PATH=" & paths.path, "LC_ALL=C", "XDG_RUNTIME_DIR=" & runtime,
    "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus"]

proc credentialTransaction*(paths: CredentialPaths; uid: uint32; cancelFd: cint;
                            timeoutMs=130000; stopMs=3000): int =
  let owner = systemOwnerUid(paths.ownerAnchor)
  if executableRaw(paths.manager.cstring, owner) == 0 or
      executableRaw(paths.proof.cstring, owner) == 0: return 2
  let unit = credentialUnit()
  let environment = credentialEnvironment(paths, uid)
  let child = runQuietBounded(credentialCommand(paths, unit), environment, timeoutMs, cancelFd)
  if child.kind == childExited and child.status < 128:
    return if child.status in 0..5: child.status else: 1
  if child.started:
    # Only the exact fresh unit can be stopped. systemd owns its cgroup
    # and enforces the existing 125-second service deadline independently.
    if executableRaw(paths.control.cstring, owner) == 0: return 6
    let stop = runQuietBounded(@[paths.control, "--user", "--no-block", "stop", unit],
                               environment, stopMs, -1)
    if stop.kind != childExited or stop.status != 0: return 6
  case child.kind
  of childCancelled: 3
  of childTimedOut: 5
  of childSpawnFailed: 2
  of childCleanupUncertain: 6
  else: 1

proc credentialSelfTest*(): bool =
  let paths = CredentialPaths(manager: "/fixture/manager", control: "/fixture/control",
    proof: "/fixture/proof", ownerAnchor: "/fixture/usr", runtimeRoot: "/fixture/run", path: "/fixture/bin")
  let unit = "labwc-primary-gpg-0123456789abcdef0123456789abcdef.service"
  let command = credentialCommand(paths, unit)
  if command.len != 22 or command[0] != paths.manager or command[^1] != paths.proof or
      "--property=PrivateUsers=no" notin command or "--property=RuntimeMaxSec=125s" notin command or
      "--property=KillMode=control-group" notin command or
      ("--unit=" & unit) notin command: return false
  if credentialEnvironment(paths, 1000) != @["PATH=/fixture/bin", "LC_ALL=C",
      "XDG_RUNTIME_DIR=/fixture/run/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/fixture/run/1000/bus"]:
    return false
  for invalid in ["", "other.service", "labwc-primary-gpg-../../other.service"]:
    var rejected = false
    try: discard credentialCommand(paths, invalid)
    except ValueError: rejected = true
    if not rejected: return false
  true
