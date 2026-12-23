## Dedicated calendar LuaJIT worker. Reuse the existing interpreter-only
## seccomp/rlimit implementation; never link this module into the GTK client.
import std/os
import posix

{.compile:"../labwc-appearance/bounded_transport.c".}
{.compile:"../labwc-appearance/extension_sandbox.c".}
proc runExtension() {.importc:"ap_extension_run",cdecl,
  header:"\"../labwc-appearance/extension_sandbox.h\"",noreturn.}

when isMainModule:
  if paramCount()!=0 or getuid()==0 or getuid()!=geteuid():quit(64)
  runExtension()
