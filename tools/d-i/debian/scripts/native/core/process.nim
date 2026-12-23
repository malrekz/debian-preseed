## Exact argv/explicit environment process replacement. No PATH lookup,
## shell, process-group operation, descriptor sweeping or privilege change.
{.emit: """
#include <signal.h>
#include <unistd.h>
static int native_unblock_shutdown(void) {
    sigset_t set;
    if (sigemptyset(&set) || sigaddset(&set, SIGHUP) ||
        sigaddset(&set, SIGINT) || sigaddset(&set, SIGTERM)) return -1;
    return sigprocmask(SIG_UNBLOCK, &set, NULL);
}
static int native_exec_inherited(const char *path, char *const *argv) {
    return execv(path, argv);
}
static int native_exec_explicit(const char *path, char *const *argv, char *const *env) {
    return execve(path, argv, env);
}
""".}
proc unblockRaw(): cint {.importc: "native_unblock_shutdown", nodecl.}
proc execInheritedRaw(path: cstring; argv: cstringArray): cint
  {.importc: "native_exec_inherited", nodecl.}
proc execExplicitRaw(path: cstring; argv, env: cstringArray): cint
  {.importc: "native_exec_explicit", nodecl.}

proc validateExecArguments*(argv: openArray[string]) =
  if argv.len == 0 or argv[0].len < 2 or argv[0][0] != '/':
    raise newException(ValueError, "absolute payload executable required")
  for argument in argv:
    if '\0' in argument: raise newException(ValueError, "invalid payload argument")

proc unblockShutdown*() =
  if unblockRaw() != 0:
    raise newException(IOError, "cannot restore payload shutdown signals")

proc execInherited*(argv: seq[string]) {.noreturn.} =
  validateExecArguments(argv)
  let vector = allocCStringArray(argv)
  defer: deallocCStringArray(vector)
  discard execInheritedRaw(argv[0].cstring, vector)
  raise newException(IOError, "payload exec failed")

proc execExplicit*(argv, environment: seq[string]) {.noreturn.} =
  validateExecArguments(argv)
  let vector = allocCStringArray(argv)
  defer: deallocCStringArray(vector)
  let env = allocCStringArray(environment)
  defer: deallocCStringArray(env)
  discard execExplicitRaw(argv[0].cstring, vector, env)
  raise newException(IOError, "payload exec failed")
