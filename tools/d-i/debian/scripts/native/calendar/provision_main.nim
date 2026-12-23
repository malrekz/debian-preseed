## Installer-only initializer for a fresh native journal. No session,
## network, wallet, legacy input, root privileges or arbitrary paths.
## The installer supplies random identities; normal service startup cannot
## invoke this entrypoint or reset missing/damaged state.
import std/os
import posix
import ../session/account
import "../labwc-appearance/safe_fs"
import ./[identity,journal,journal_store]

proc provisionMain*(args:seq[string]):int =
  if args.len!=3 or args[0]!="--initialize":return 64
  if getuid()==0 or getuid()!=geteuid() or getgid()!=getegid():return 4
  try:
    let store=operationId(args[1])
    let binding=args[2]
    discard newJournal(store,binding)
    let account=discoverAccountIdentity()
    if account.uid<1000:return 4
    var home=openTree(account.home,account.uid,true)
    # A previous journal must never be treated as a fresh install.
    home.mkdir(".local/state/labwc-calendar-native")
    let root=account.home & "/.local/state/labwc-calendar-native"
    initializeFreshJournal(root,account.uid,store,binding)
    var owner=openJournal(root,account.uid,store,binding)
    if int64(owner.ownerRevision())!=0:return 4
    if owner.snapshot().encode()!=newJournal(store,binding).encode():return 4
    # Public schema number only. No account data or credentials in logs.
    stdout.writeLine($JournalSchema)
    return 0
  except CatchableError:return 4

when isMainModule:quit(provisionMain(commandLineParams()))
