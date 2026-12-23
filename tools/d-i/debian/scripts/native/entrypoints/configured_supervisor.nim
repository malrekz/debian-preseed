## Configured package-client service owner. The native dispatcher supplies
## the closed argument and environment-name contract directly; there is no
## Python worker or secondary interpreter/exec handoff.
when not defined(linux) or not defined(amd64) or not defined(configuredSupervisor):
  {.error: "unsupported configured client supervisor target".}
import std/[os,posix]
import native_configured_scope, native_supervisor

try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]: quit(if configuredSelfTest(): 0 else: 1)
  if getuid()==0 or getuid()!=geteuid(): quit(1)
  quit(superviseConfigured(parseConfiguredRequest(args,getCurrentDir(),readConfiguredEnvironment())))
except CatchableError:
  stderr.writeLine("configured native supervisor admission failed")
  quit(1)
