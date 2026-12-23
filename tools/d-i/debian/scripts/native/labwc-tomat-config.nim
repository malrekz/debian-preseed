## Restricted one-shot policy evaluator. No GTK, no config writes, no app launch.
import std/os
import posix
{.compile: "tomat_config_eval.c".}
proc tomat_config_run(longBreak: cint): cint
  {.importc, cdecl, header: "tomat_config_eval.h".}
if paramCount() != 1 or getuid() == 0 or getuid() != geteuid(): quit(2)
case paramStr(1)
of "break": quit(int(tomat_config_run(0)))
of "long-break": quit(int(tomat_config_run(1)))
else: quit(2)
