## Staged native privileged executable. Install at the existing Polkit
## executable path only after independent policy and transaction acceptance.
import std/os
import posix
import bounded_transport, safe_fs, providers, root_dispatch, runtime_contract

when isMainModule:
  discard umask(Mode(0o077))
  let roots = RootRuntime(providers: ProviderRoots(registry: AppearanceData,
    usr: UsrRoot, share: UsrShare, localShare: LocalShare),
    etcRoot: EtcRoot, varLibRoot: VarLibRoot)
  try:
    dispatchRoot(roots, commandLineParams())
  except FsFailure as error:
    stderr.writeLine("Greeter appearance: " & error.msg)
    quit(if error.kind == fsOutcomeUnknown: 4 else: 1)
  except TransportFailure:
    stderr.writeLine("Greeter appearance: transport failed; reconcile any retained journal.")
    quit(4)
  except CatchableError as error:
    stderr.writeLine("Greeter appearance: " & error.msg)
    quit(1)
