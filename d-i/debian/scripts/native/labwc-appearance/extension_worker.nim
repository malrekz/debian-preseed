## The only native executable linking LuaJIT. No installed-data, UI,
## transaction or privileged module is imported into this process.
import std/os
import posix

{.compile: "bounded_transport.c".}
{.compile: "extension_sandbox.c".}
proc runExtension() {.importc: "ap_extension_run", cdecl,
                      header: "\"extension_sandbox.h\"", noreturn.}

when isMainModule:
  if paramCount() != 0 or getuid() == 0 or getuid() != geteuid():
    quit(64)
  runExtension()
