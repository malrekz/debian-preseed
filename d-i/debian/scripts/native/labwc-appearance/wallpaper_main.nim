## Staged Waypaper greeter bridge. Swaybg and Swaylock continue to use
## their existing session-owned wallpaper publisher. No GTK or Python
## runtime is required by this worker.
import std/[os, options]
import posix
import bounded_json, safe_fs, bounded_transport, wallpaper_account, runtime_contract

proc main(args: seq[string]): int =
  if getuid() == 0 or getuid() != geteuid(): invalid("ordinary desktop account required")
  let uid = uint32(getuid())
  let roots = WallpaperRoots(home: accountHome(uid), gallery: GalleryRoot,
    greeter: EtcRoot & "/greetd")
  if args == @["--current"]:
    let path = currentGreeterWallpaper(roots.greeter)
    if path.isNone: return 2
    stdout.writeLine(path.get())
    return 0
  if args.len != 3 or args[0] != "--apply" or args[1] != "--":
    invalid("expected --current or --apply -- PATH")
  let response = requestWallpaper(args[2], roots, uid, LocalLibexec & "/labwc-appearance-greeter")
  case response.status
  of 0: 0
  of 126, 127: 3
  of 4: 4
  else:
    # A legacy privileged helper may report generic failure even after a
    # partial operation. Preserve uncertainty and never retry automatically.
    4

when isMainModule:
  discard umask(Mode(0o077))
  try:
    quit(main(commandLineParams()))
  except TransportFailure:
    stderr.writeLine("Greeter wallpaper outcome uncertain; reconcile before retrying.")
    quit(4)
  except FsFailure as error:
    stderr.writeLine("Greeter wallpaper: " & error.msg)
    quit(if error.kind == fsOutcomeUnknown: 4 else: 1)
  except CatchableError as error:
    stderr.writeLine("Greeter wallpaper: " & error.msg)
    quit(1)
