## Shared native TUI and descriptor-bound transaction contract.
import std/[os, posix, strutils]

{.compile: "transfer_guard.c".}
{.push cdecl.}
proc transferHome(output: cstring; capacity: csize_t): cint {.importc: "transfer_home".}
proc transferDestination(path: cstring): cint {.importc: "transfer_destination".}
proc transferInput(path: cstring; directoryOk, torrent: cint): cint {.importc: "transfer_input".}
proc transferStage(dest: cint; name: cstring; capacity: csize_t): cint {.importc: "transfer_stage".}
proc transferRun(stage, input, network, password: cint; argv: cstringArray; output: cstring; cwdInput: cint): cint {.importc: "transfer_run".}
proc transferPublish(dest, stage: cint; stageName, name: cstring; fileOnly: cint): cint {.importc: "transfer_publish".}
proc transferAuditDirectory(stage: cint; name: cstring): cint {.importc: "transfer_audit_directory".}
proc transferPublishDirectory(dest, stage: cint; stageName, child, name: cstring): cint {.importc: "transfer_publish_directory".}
proc transferEmptyStage(dest: cint; stageName: cstring): cint {.importc: "transfer_empty_stage".}
proc transferMkdir(stage: cint; name: cstring): cint {.importc: "transfer_mkdir".}
proc transferRemove(stage: cint; name: cstring): cint {.importc: "transfer_remove".}
proc transferDht(stage: cint): cint {.importc: "transfer_dht".}
proc transferKernel(): cint {.importc: "transfer_kernel".}
{.pop.}

type
  Cancelled* = object of CatchableError
  TransferError* = object of CatchableError
  Transaction* = object
    dest, stage: cint
    directory, stageName: string
    published: bool

proc fail*(message: string) {.noreturn.} =
  raise newException(TransferError, message)

proc systemFailure(message: string) {.noreturn.} =
  let error = osLastError()
  fail(message & ": " & osErrorMsg(error))

proc safeDisplay*(s: string): string =
  for ch in s:
    if ord(ch) < 32 or ord(ch) == 127: result.add('?')
    else: result.add(ch)

proc home*(): string =
  var buffer: array[4096, char]
  if transferHome(cast[cstring](addr buffer[0]), csize_t(buffer.len)) != 0:
    systemFailure("desktop account home unavailable")
  result = $cast[cstring](addr buffer[0])

proc requireTerminal*() =
  if getuid() == 0 or getuid() != geteuid(): fail("run as the desktop account, not root/sudo")
  if isatty(0) == 0 or isatty(1) == 0:
    fail("interactive terminal required")
  if transferKernel() < 3: fail("Landlock ABI 3 or newer required; no unconfined fallback")
  discard home()
  discard umask(Mode(0o077))

func cFlag*(value: bool): cint {.inline.} =
  if value: 1.cint else: 0.cint

const maxPromptBytes = 65536

proc boundedLine*(input: File): string =
  ## Read through the line terminator even after overflow, so a rejected
  ## paste cannot become the next menu selection. Retain at most one extra
  ## byte for a possible CR in CRLF; do not allocate for the discarded tail.
  var overflow = false
  while true:
    var ch: char
    try:
      ch = input.readChar()
    except EOFError:
      if result.len == 0 and not overflow:
        raise newException(Cancelled, "end of input")
      break
    if ch == '\n':
      if not overflow and result.len > 0 and result[^1] == '\r':
        result.setLen(result.len - 1)
      break
    if not overflow:
      if result.len == maxPromptBytes + 1: overflow = true
      else: result.add(ch)
  if overflow or result.len > maxPromptBytes: fail("input exceeds limit")

proc prompt*(message: string; default = ""): string =
  stdout.write(message & (if default.len > 0: " [" & safeDisplay(default) & "]" else: "") & ": ")
  stdout.flushFile()
  result = boundedLine(stdin)
  if result.len == 0: result = default
  if result.len > maxPromptBytes: fail("input exceeds limit")
  for ch in result:
    if ord(ch) < 32 or ord(ch) == 127: fail("control character in input")

proc menu*(title: string; items: openArray[string]): int =
  echo "\n", title
  for i, item in items: echo "  ", i + 1, ". ", item
  echo "  0. Back"
  let value = prompt("Select", "0")
  try:
    result = parseInt(value)
  except ValueError:
    fail("invalid selection")
  if result < 0 or result > items.len: fail("invalid selection")

proc pathInput*(value: string): string =
  if value.len == 0: raise newException(Cancelled, "empty path")
  if value.startsWith("~/"): result = home() & value[1..^1]
  elif value == "~": result = home()
  elif value.isAbsolute: result = value
  else: result = getCurrentDir() / value
  # Deliberately do not normalize away traversal or symlink components.
  if result.len > 1 and result.endsWith("/"): result.setLen(result.len - 1)

proc validName*(name: string): bool =
  if name.len notin 1..200 or name in [".", ".."] or name.startsWith(".transfer-"): return false
  for ch in name:
    if ch in {'/', '\\'} or ord(ch) < 32 or ord(ch) == 127: return false
  true

proc outputName*(message, default: string): string =
  result = prompt(message, default)
  if not validName(result): fail("use a single non-special filename (1–200 bytes)")

proc defaultDirectory*(): string =
  let downloads = home() / "Downloads"
  if dirExists(downloads): downloads else: home()

proc destination*(): string =
  pathInput(prompt("Existing destination directory", defaultDirectory()))

proc beginTransaction*(directory: string): Transaction =
  result.dest = transferDestination(directory.cstring)
  result.stage = -1
  if result.dest < 0: systemFailure("destination rejected (home or mounted /run/media/<account> only)")
  result.directory = directory
  var name: array[64, char]
  result.stage = transferStage(result.dest, cast[cstring](addr name[0]), csize_t(name.len))
  if result.stage < 0:
    let error = osLastError()
    discard posix.close(result.dest)
    fail("cannot create private workspace: " & osErrorMsg(error))
  result.stageName = $cast[cstring](addr name[0])

proc finish*(tx: var Transaction) =
  if tx.stage >= 0:
    discard posix.close(tx.stage)
    tx.stage = -1
  if tx.dest >= 0:
    if not tx.published and transferEmptyStage(tx.dest, tx.stageName.cstring) != 0:
      stderr.writeLine("Unpublished workspace retained: " & safeDisplay(tx.directory / tx.stageName))
    discard posix.close(tx.dest)
    tx.dest = -1

proc inputFile*(path: string; directoryOk = false; torrent = false): cint =
  result = transferInput(path.cstring, cFlag(directoryOk), cFlag(torrent))
  if result < 0: systemFailure("input rejected")

proc run*(tx: Transaction; args: seq[string]; input: cint = -1; network = false; password: cint = 0; output = ""; cwdInput = false) =
  let argv = allocCStringArray(args)
  defer: deallocCStringArray(argv)
  let status = transferRun(tx.stage, input, cFlag(network), password, argv, output.cstring, cFlag(cwdInput))
  if status == -2:
    # No proof of retirement: do not run deferred stage mutations or return
    # to the menu. The direct child has a mandatory parent-death signal.
    quit("Engine retirement uncertain; private workspace retained: " &
         safeDisplay(tx.directory / tx.stageName), 1)
  if status < 0: systemFailure("unable to launch or reap engine")
  if status in [129.cint, 130.cint, 143.cint]:
    raise newException(Cancelled, "operation interrupted")
  if status != 0: fail("engine exited with status " & $status & (if status == 125: " (mandatory sandbox admission failed)" else: ""))

proc makePrivateDirectory*(tx: Transaction; name: string) =
  if transferMkdir(tx.stage, name.cstring) != 0: systemFailure("private directory creation failed")

proc removeInternal*(tx: Transaction; name: string) =
  if transferRemove(tx.stage, name.cstring) != 0: systemFailure("private artifact cleanup failed")

proc prepareDht*(tx: Transaction) =
  if transferDht(tx.stage) != 0: systemFailure("private DHT initialization failed")

proc publish*(tx: var Transaction; name: string; fileOnly = false) =
  if not validName(name): fail("invalid final name")
  if transferPublish(tx.dest, tx.stage, tx.stageName.cstring, name.cstring, cFlag(fileOnly)) != 0:
    systemFailure("publication rejected (unsafe output or destination already exists)")
  tx.published = true
  echo "Completed: ", safeDisplay(tx.directory / name)

proc workspacePath*(tx: Transaction; name: string): string =
  if not validName(name): fail("invalid workspace filename")
  tx.directory / tx.stageName / name

proc auditDirectory*(tx: Transaction; child: string) =
  if transferAuditDirectory(tx.stage, child.cstring) != 0:
    systemFailure("unsafe extraction result")

proc publishDirectory*(tx: var Transaction; child, name: string) =
  if not validName(child) or not validName(name): fail("invalid directory name")
  if transferPublishDirectory(tx.dest, tx.stage, tx.stageName.cstring, child.cstring, name.cstring) != 0:
    systemFailure("directory publication rejected (unsafe output or destination already exists)")
  tx.published = true
  echo "Completed: ", safeDisplay(tx.directory / name)

proc pauseMenu*() =
  discard prompt("Press Enter to return")
