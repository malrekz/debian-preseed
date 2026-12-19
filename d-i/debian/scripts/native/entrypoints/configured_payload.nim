## Fixed scoped configured-app payload environment loader.
## The parent has already admitted the executable and selected the network
## policy; this process consumes the exact sealed environment descriptor,
## closes it, and replaces itself with the admitted vendor executable.
import std/[os,posix]
import native_environment, native_descriptors, native_process

proc selfTest(): int =
  if parseEnvironmentBlock("HOME=/fixture\0TOKEN=one=two\n\xff\0EMPTY=\0") !=
      @["HOME=/fixture", "TOKEN=one=two\n\xff", "EMPTY="]: return 1
  for invalid in ["", "A=x", "A=x\0A=y\0", "0A=x\0", "A\0", "A=x\0\0"]:
    var rejected = false
    try: discard parseEnvironmentBlock(invalid)
    except ValueError: rejected = true
    if not rejected: return 1
  0

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"]: quit(selfTest())
  if args.len < 2: quit(1)
  let fd=parseDescriptor(args[0])
  let payload=args[1..^1]
  var environment:seq[string]
  try:
    validateExecArguments(payload)
    environment=parseEnvironmentBlock(readSealedArguments(fd,MaxEnvironmentBytes))
  finally:
    discard posix.close(fd)
  execExplicit(payload,environment)
except CatchableError:
  # Do not log environment values or arbitrary application arguments.
  stderr.writeLine("labwc-configured-payload: environment admission or exec failed")
  quit(1)
