## Direct argv-preserving replacement of the former Perl default-model CLI.
import std/[os,tables]
import ai_runtime_config,native_process

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if configSelfTest():0 else:1)
  if args == @["--installer-invalid-argument"]:return 64
  let config=whisperConfig()
  var command= @[config["WHISPER_CLI"]]
  if not explicitModel(args):command.add(["--model",config["WHISPER_MODEL"]])
  command.add(args)
  execInherited(command)

try:quit(main())
except CatchableError:
  stderr.writeLine("whisper-cli: managed configuration or executable rejected")
  quit(1)
